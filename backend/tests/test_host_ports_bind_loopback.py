"""The backend, MinIO's S3 API and the registry publish on loopback only (TheHub #60841).

All three used to publish on 0.0.0.0/[::] and relied on one Windows firewall
rule over 192.0.2.0/24 to keep the LAN out. They were on every interface for
one reason: Concourse garden task containers reached them by the host's LAN
address (192.0.2.14 here, a documentation stand-in: the real one is in the
operator's private config, TheHub #63037), because they resolve through public DNS and cannot see
`host.docker.internal` or a compose service name.

They now dial 192.168.65.254 instead, the address Docker Desktop answers
`host.docker.internal` with. It lands on this machine's loopback, so a
127.0.0.1 publish answers there (measured 2026-10-18 from the worker's network
namespace) and refuses on 192.0.2.14. The two halves only work together: a
loopback bind with a pipeline still on the LAN address is a dead build, which
is what these tests stop.
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CONCOURSE = ROOT / "deploy" / "concourse"
MYKRONOS_COMPOSE = ROOT / "deploy" / "mykronos" / "docker-compose.yml"
CONCOURSE_COMPOSE = CONCOURSE / "docker-compose.yml"

HOST_GATEWAY = "192.168.65.254"

#: (compose file, service, container port). Each is reached by Concourse tasks.
LOOPBACK_ONLY = [
    (MYKRONOS_COMPOSE, "backend", 8100),
    (CONCOURSE_COMPOSE, "minio", 9000),
    (CONCOURSE_COMPOSE, "registry", 5000),
]

#: Every file a pipeline's host addresses come from.
PIPELINE_ADDRESS_SOURCES = [
    CONCOURSE / "vars" / "mykronos.yml",
    CONCOURSE / "vars" / "personal-soc.yml",
    CONCOURSE / "vars" / "thehub.yml",
    CONCOURSE / "set-pipeline.ps1",
    CONCOURSE / "set-personal-soc-pipeline.ps1",
    CONCOURSE / "set-thehub-pipeline.ps1",
]


_SUBST = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}")


def _resolve_defaults(binding: str) -> str:
    """Render a compose port string with no environment set.

    `${NAME:-default}` and `${NAME-default}` become their default. A bare
    `${NAME}` has no safe default, so it is left in place and fails the
    loopback assertion.
    """

    def _sub(match: re.Match[str]) -> str:
        default = match.group(2)
        return match.group(0) if default is None else default

    return _SUBST.sub(_sub, binding)


@pytest.mark.parametrize(
    ("raw", "loopback"),
    [
        ("${MYKRONOS_BIND:-127.0.0.1}:8100:8100", True),
        ("${MYKRONOS_BIND-127.0.0.1}:8100:8100", True),
        ("${MYKRONOS_BIND}:8100:8100", False),
        ("${MYKRONOS_BIND:-0.0.0.0}:8100:8100", False),
        ("127.0.0.1:8100:8100", True),
    ],
)
def test_default_substitutions_resolve_before_the_loopback_check(raw: str, loopback: bool) -> None:
    assert _resolve_defaults(raw).startswith("127.0.0.1:") is loopback


def _ports(compose: Path, service: str) -> list[str]:
    services = yaml.safe_load(compose.read_text(encoding="utf-8"))["services"]
    return [str(p) for p in services[service].get("ports", [])]


@pytest.mark.parametrize(("compose", "service", "port"), LOOPBACK_ONLY)
def test_the_port_is_published_on_loopback_only(compose: Path, service: str, port: int) -> None:
    published = [p for p in _ports(compose, service) if p.rsplit(":", 1)[-1] == str(port)]
    assert published, f"{service} no longer publishes {port}; its consumers would lose it"
    for binding in published:
        assert _resolve_defaults(binding).startswith("127.0.0.1:"), (
            f"{service} publishes {binding!r} beyond loopback (TheHub #60841)"
        )


#: The hub host's real LAN address, from the operator's private config
#: (deploy/OperatorEndpoint.ps1). Unset in CI: this repository is public and
#: holds no real address, so the RFC 1918 rule below stands in for it.
LAN_ADDRESS_ENV = "MYKRONOS_HUB_LAN_ADDRESS"
_PLACEHOLDER_NETS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_RFC1918 = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_QUAD = r"\d{1,3}(?:\.\d{1,3}){3}"
#: A URL, an address:port or a `*-host:` value; prose naming an address is fine.
_DIAL = re.compile(rf"https?://({_QUAD})|({_QUAD}):\d+|-host:\s*({_QUAD})")


def _operator_lan_address() -> ipaddress.IPv4Address | None:
    """The operator's value when one is set and is not a placeholder."""
    raw = os.environ.get(LAN_ADDRESS_ENV, "").strip()
    try:
        address = ipaddress.IPv4Address(raw)
    except ValueError:
        return None
    return None if any(address in net for net in _PLACEHOLDER_NETS) else address


def _lan_dials(text: str, lan_address: ipaddress.IPv4Address | None) -> list[str]:
    """Each address `text` dials that names a LAN rather than this host's gateway:
    the operator's LAN address when it is known, and any RFC 1918 address but
    Docker Desktop's host gateway always. Masked, because CI logs are public."""
    found = []
    for match in _DIAL.finditer(text):
        literal = next(g for g in match.groups() if g)
        try:
            address = ipaddress.IPv4Address(literal)
        except ValueError:
            continue
        if literal == HOST_GATEWAY:
            continue
        if any(address in net for net in _RFC1918) or address == lan_address:
            found.append(".".join(literal.split(".")[:2]) + ".x.x")
    return found


@pytest.mark.parametrize(
    ("text", "lan", "faults"),
    [
        # Docs-range stand-ins for an operator address: the configured value is
        # refused even outside RFC 1918, and only where it is dialled.
        ("url: http://198.51.100.7:8100", "198.51.100.7", 1),
        ("the hub is 198.51.100.7 on the LAN", "198.51.100.7", 0),
        # Unconfigured: any RFC 1918 dial, in each block, in each shape.
        ("url: http://10.0.0.5/api", None, 1),
        ("registry: 172.16.1.1:5000", None, 1),
        ("minio-host: 192.168.255.1", None, 1),
        ("url: http://192.168.65.254:8100", None, 0),
        ("url: http://203.0.113.9:8100", None, 0),
        ("version 10.0.3.4 in prose", None, 0),
    ],
)
def test_the_lan_dial_rule_can_fail(text: str, lan: str | None, faults: int) -> None:
    address = None if lan is None else ipaddress.IPv4Address(lan)
    assert len(_lan_dials(text, address)) == faults


@pytest.mark.parametrize("source", PIPELINE_ADDRESS_SOURCES, ids=lambda p: p.name)
def test_no_pipeline_dials_the_lan_address(source: Path) -> None:
    """A loopback publish refuses on the LAN address, so a task dialling it fails.

    The real address is the operator's (MYKRONOS_HUB_LAN_ADDRESS), never in
    this tree; with or without it, a pipeline dials no RFC 1918 address but
    Docker Desktop's host gateway (review of TheHub #63037 B, F2)."""
    dialled = _lan_dials(source.read_text(encoding="utf-8"), _operator_lan_address())
    assert not dialled, (
        f"{source.name} still addresses this host by a LAN address {dialled}; use "
        f"{HOST_GATEWAY}, Docker Desktop's host gateway, which reaches loopback-published ports"
    )


#: The two services whose address is in Vault, not here (TheHub #63537), and the
#: var each pipeline names it by.
IN_VAULT = {"minio": "minio-endpoint", "registry": "registry"}


def test_the_pipelines_reach_each_loopback_port_through_the_host_gateway() -> None:
    """A service in IN_VAULT is reached through its var, and no file its address
    used to be in holds one; the value itself is not here to check."""
    stems = ("mykronos", "personal-soc", "thehub")
    vars_text = "\n".join(
        (CONCOURSE / "vars" / f"{stem}.yml").read_text(encoding="utf-8") for stem in stems
    )
    for _, service, port in LOOPBACK_ONLY:
        if service not in IN_VAULT:
            assert f"{HOST_GATEWAY}:{port}" in vars_text, (
                f"no pipeline var reaches {service} on {HOST_GATEWAY}:{port}"
            )
            continue
        for stem in stems:
            pipeline = (CONCOURSE / "pipelines" / f"{stem}.yml").read_text(encoding="utf-8")
            code = [ln for ln in pipeline.splitlines() if not ln.lstrip().startswith("#")]
            assert any(f"(({IN_VAULT[service]}))" in ln for ln in code), (stem, service)
        for source in PIPELINE_ADDRESS_SOURCES:
            assert not re.search(rf"[\w.-]:{port}\b", source.read_text(encoding="utf-8")), (
                f"{source.name} gives an address on port {port}; {service}'s is in Vault"
            )
