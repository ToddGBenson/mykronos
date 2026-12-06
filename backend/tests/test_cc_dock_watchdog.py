"""The dock watchdog on the Linux worker host (TheHub #63035).

The host's USB Ethernet dock (driver cdc_ncm) jams: the kernel logs "NETDEV
WATCHDOG: ... transmit queue 0 timed out" and the adapter passes nothing,
while NetworkManager keeps its LAN route (metric 100) ahead of the Wi-Fi's
(600). The Concourse workers then cannot reach the TSA and stall
("all worker SSH gateways unreachable"); it happened three times in two
weeks, and the last one blocked every TheHub pull request.

The watchdog follows the kernel log and, on such a line from a cdc_ncm
interface whose own gateway no longer answers through it, disconnects that
interface with NetworkManager, so the LAN route falls back to the Wi-Fi. It
acts once until a human re-arms it, never when the Wi-Fi has no address and
LAN route to fall back to, and never on a wireless interface.

Everything the watchdog does to the host goes through an injected command
runner, so these tests run it without root, a network or a dock. The log
line is the one captured on the host, with its interface name and bus
address replaced.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "deploy" / "concourse" / "linux-worker" / "dock-watchdog"
SCRIPT = DIR / "cc_dock_watchdog.py"
UNIT = DIR / "cc-dock-watchdog.service"
README = ROOT / "deploy" / "concourse" / "linux-worker" / "README.md"

DOCK = "enxdeadbeef0001"
WIFI = "wlan-test0"
OTHER = "eth-test0"

# The captured line (2026-12-06), interface and bus address replaced.
JAM = (f"cdc_ncm 9-9.9:1.5 {DOCK}: NETDEV WATCHDOG: CPU: 7: transmit queue 0 "
       "timed out 5247 ms")
# The older kernel format: "NETDEV WATCHDOG: <if> (<driver>): ...".
JAM_OLD_FORMAT = f"NETDEV WATCHDOG: {DOCK} (cdc_ncm): transmit queue 0 timed out"


def _load() -> Any:
    assert SCRIPT.is_file(), f"{SCRIPT.relative_to(ROOT)} is missing"
    spec = importlib.util.spec_from_file_location("cc_dock_watchdog", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["cc_dock_watchdog"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def wd() -> Any:
    return _load()


# -- AC1: the detector (a pure function) ---------------------------------------
def test_a_cdc_ncm_transmit_timeout_names_its_interface(wd) -> None:
    assert wd.jammed_interface(JAM) == (DOCK, "cdc_ncm")


def test_the_older_kernel_format_is_read_too(wd) -> None:
    assert wd.jammed_interface(JAM_OLD_FORMAT) == (DOCK, "cdc_ncm")


@pytest.mark.parametrize("line", [
    "",
    "usb 9-9.9: new high-speed USB device number 7 using xhci_hcd",
    f"cdc_ncm 9-9.9:1.5 {DOCK}: renamed from usb0",
    "wlan-test0: deauthenticating from 00:00:00:00:00:00 by local choice (Reason: 3)",
])
def test_an_unrelated_line_is_nothing(wd, line) -> None:
    assert wd.jammed_interface(line) is None


def test_a_timeout_on_another_driver_is_reported_with_that_driver(wd) -> None:
    """The detector names what timed out; deciding it is not the dock is
    the handler's job (test_a_timeout_on_another_interface_does_nothing)."""
    line = (f"r8169 0000:02:00.0 {OTHER}: NETDEV WATCHDOG: CPU: 1: transmit queue 0 "
            "timed out 5000 ms")
    assert wd.jammed_interface(line) == (OTHER, "r8169")


# -- the host, faked -------------------------------------------------------------
class FakeHost:
    """sysfs as a directory tree, and every command the watchdog runs."""

    def __init__(self, tmp: Path, *, gateway_answers: bool = False, wifi_addr: bool = True,
                 wifi_lan_route: bool = True) -> None:
        self.sys = tmp / "sys"
        self.state = tmp / "run"
        self.calls: list[list[str]] = []
        self.gateway_answers = gateway_answers
        self.wifi_addr = wifi_addr
        self.wifi_lan_route = wifi_lan_route
        for name, driver, wireless in ((DOCK, "cdc_ncm", False), (WIFI, "iwlwifi", True),
                                       (OTHER, "r8169", False)):
            dev = self.sys / "class" / "net" / name / "device"
            drv = self.sys / "bus" / "drivers" / driver
            drv.mkdir(parents=True, exist_ok=True)
            dev.mkdir(parents=True)
            (dev / "driver").symlink_to(drv)
            if wireless:
                (self.sys / "class" / "net" / name / "wireless").mkdir()

    def run(self, argv: list[str]) -> tuple[int, str]:
        self.calls.append(list(argv))
        if argv[:3] == ["ip", "-j", "addr"]:
            addrs = [{"ifname": DOCK, "addr_info": [{"family": "inet", "local": "10.9.9.4"}]},
                     {"ifname": WIFI, "addr_info": ([{"family": "inet", "local": "10.9.9.5"}]
                                                   if self.wifi_addr else [])}]
            return 0, json.dumps(addrs)
        if argv[:3] == ["ip", "-j", "route"]:
            routes = [{"dst": "default", "gateway": "10.9.9.1", "dev": WIFI, "metric": 600},
                      {"dst": "default", "gateway": "10.9.9.1", "dev": DOCK, "metric": 20100},
                      {"dst": "10.9.9.0/24", "dev": DOCK, "scope": "link", "metric": 100}]
            if self.wifi_lan_route:
                routes.append({"dst": "10.9.9.0/24", "dev": WIFI, "scope": "link", "metric": 600})
            return 0, json.dumps(routes)
        if argv[0] == "ping":
            return (0 if self.gateway_answers else 1), ""
        if argv[0] == "nmcli":
            return 0, f"Device '{argv[-1]}' successfully disconnected."
        raise AssertionError(f"the watchdog ran something unexpected: {argv}")

    def actions(self) -> list[list[str]]:
        return [c for c in self.calls if c[0] == "nmcli"]


def _watchdog(wd, host: FakeHost, logs: list[str], **kw: Any) -> Any:
    return wd.Watchdog(run=host.run, sysfs=host.sys, state_dir=host.state, log=logs.append, **kw)


# -- AC1: the action --------------------------------------------------------------
def test_a_jammed_dock_is_disconnected_so_the_lan_falls_back_to_wifi(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == [["nmcli", "device", "disconnect", DOCK]]
    assert any("FIRED" in line and DOCK in line for line in logs), logs


def test_its_own_gateway_is_pinged_through_it_first(wd, tmp_path) -> None:
    """The gateway is read from the routes at run time: no address is
    configured anywhere."""
    host, logs = FakeHost(tmp_path), []
    _watchdog(wd, host, logs).handle(JAM)
    pings = [c for c in host.calls if c[0] == "ping"]
    assert pings and all("-I" in c and c[c.index("-I") + 1] == DOCK for c in pings)
    assert all(c[-1] == "10.9.9.1" for c in pings)


def test_a_dock_whose_gateway_still_answers_is_left_alone(wd, tmp_path) -> None:
    """One timeout the adapter recovered from costs nothing."""
    host, logs = FakeHost(tmp_path, gateway_answers=True), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == []
    assert any("not acting" in line for line in logs), logs


def test_a_timeout_on_another_interface_does_nothing(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path), []
    _watchdog(wd, host, logs).handle(
        f"r8169 0000:02:00.0 {OTHER}: NETDEV WATCHDOG: CPU: 1: transmit queue 0 timed out 5000 ms")
    assert host.actions() == []


def test_the_driver_is_read_from_sysfs_not_trusted_from_the_line(wd, tmp_path) -> None:
    """A line that claims cdc_ncm for an interface whose driver is not
    cdc_ncm does nothing: the interface is resolved by its driver."""
    host, logs = FakeHost(tmp_path), []
    _watchdog(wd, host, logs).handle(
        f"cdc_ncm 9-9.9:1.5 {OTHER}: NETDEV WATCHDOG: transmit queue 0 timed out")
    assert host.actions() == []


def test_an_unrelated_line_runs_nothing_at_all(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path), []
    _watchdog(wd, host, logs).handle("usb 9-9.9: new high-speed USB device number 7 using xhci_hcd")
    assert host.calls == []


# -- AC2: safe by construction ------------------------------------------------------
def test_it_acts_once_until_rearmed(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path), []
    w = _watchdog(wd, host, logs)
    w.handle(JAM)
    w.handle(JAM)
    _watchdog(wd, host, logs).handle(JAM)  # a restarted service reads the same state
    assert len(host.actions()) == 1
    assert any("already fired" in line for line in logs), logs


def test_rearming_lets_it_act_again(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path), []
    w = _watchdog(wd, host, logs)
    w.handle(JAM)
    w.rearm(DOCK)
    w.handle(JAM)
    assert len(host.actions()) == 2


def test_it_never_acts_without_a_wifi_to_fall_back_to(wd, tmp_path) -> None:
    """2026-11-30: the dock was dropped while the Wi-Fi had no address, and the
    host was off the network for 20 minutes. No address: not acting."""
    host, logs = FakeHost(tmp_path, wifi_addr=False), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == []
    assert any("no Wi-Fi fallback" in line for line in logs), logs


def test_it_never_acts_when_the_wifi_has_no_lan_route(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path, wifi_lan_route=False), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == []


def test_it_never_disconnects_a_wireless_interface(wd, tmp_path) -> None:
    """Even a line that names the Wi-Fi with a cdc_ncm driver prefix."""
    host, logs = FakeHost(tmp_path), []
    _watchdog(wd, host, logs).handle(
        f"cdc_ncm 9-9.9:1.5 {WIFI}: NETDEV WATCHDOG: transmit queue 0 timed out")
    assert host.actions() == []


def test_a_dry_fire_skips_only_the_gateway_check(wd, tmp_path) -> None:
    """AC4's recorded dry-fire on a healthy dock: the Wi-Fi guard and the
    once-only state still hold."""
    host, logs = FakeHost(tmp_path, gateway_answers=True), []
    _watchdog(wd, host, logs).dry_fire(DOCK)
    assert host.actions() == [["nmcli", "device", "disconnect", DOCK]]
    assert any("FIRED" in line and "dry-fire" in line for line in logs), logs
    host2, logs2 = FakeHost(tmp_path / "b", wifi_addr=False), []
    _watchdog(wd, host2, logs2).dry_fire(DOCK)
    assert host2.actions() == []


def test_the_script_touches_no_container_volume_or_wifi() -> None:
    """No command it could run names docker, compose or a volume: the words
    may appear in its prose (it says it touches none), never as an argument."""
    text = SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"[\"'](docker|compose|podman)\b", text, re.I)
    assert not re.search(r"[\"'][^\"'\n]*volume", text, re.I)
    assert "ip link set" not in text, "NetworkManager owns the device; nmcli disconnects it"
    assert "unbind" not in text


def test_the_unit_logs_under_a_fixed_identifier_and_keeps_state_in_run() -> None:
    unit = UNIT.read_text(encoding="utf-8")
    assert "SyslogIdentifier=cc-dock-watchdog" in unit
    assert "RuntimeDirectory=cc-dock-watchdog" in unit
    assert "RuntimeDirectoryPreserve=yes" in unit, "a service restart must not re-arm it"
    assert re.search(r"^Restart=always$", unit, re.M)
    assert "python3 -I" in unit


# -- the public repository carries nothing of the host's ----------------------------
def test_nothing_of_the_host_is_in_the_files() -> None:
    for path in (SCRIPT, UNIT, README, Path(__file__)):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"\b192\.168\.\d+\.\d+\b", text), path
        assert not re.search(r"\benx[0-9a-f]{12}\b", text.replace(DOCK, "")), path
        assert "/" + "home/" not in text, path
