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
SCRIPT = DIR / "dock_watchdog.py"
UNIT = DIR / "dock-watchdog.service"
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
    spec = importlib.util.spec_from_file_location("dock_watchdog", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["dock_watchdog"] = mod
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
                 wifi_lan_route: bool = True, dock_gateway: bool = True,
                 ping_missing: bool = False, answers_on_ping: int = 0,
                 nmcli_rc: int = 0, wifi_driver: str = "iwlwifi",
                 wifi_marker: str = "wireless", wifi_dst: str = "192.0.2.0/24",
                 ping_rc: int = 1) -> None:
        self.sys = tmp / "sys"
        self.state = tmp / "run"
        self.calls: list[list[str]] = []
        self.gateway_answers = gateway_answers
        self.wifi_addr = wifi_addr
        self.wifi_lan_route = wifi_lan_route
        self.dock_gateway = dock_gateway
        self.ping_missing = ping_missing
        self.answers_on_ping = answers_on_ping  # 0: never; n: the n-th ping answers
        self.pings = 0
        self.nmcli_rc = nmcli_rc
        self.wifi_dst = wifi_dst
        self.ping_rc = ping_rc  # what a ping that gets no answer exits with
        for name, driver, wireless in ((DOCK, "cdc_ncm", False), (WIFI, wifi_driver, True),
                                       (OTHER, "r8169", False)):
            dev = self.sys / "class" / "net" / name / "device"
            drv = self.sys / "bus" / "drivers" / driver
            drv.mkdir(parents=True, exist_ok=True)
            dev.mkdir(parents=True)
            (dev / "driver").symlink_to(drv)
            if wireless and wifi_marker == "wireless":
                (self.sys / "class" / "net" / name / "wireless").mkdir()
            if wireless and wifi_marker == "phy80211":
                (self.sys / "class" / "net" / name / "phy80211").mkdir()

    def command(self, argv: list[str]) -> tuple[int, str]:
        assert argv[0].startswith("/"), f"a command by absolute path, not {argv[0]!r}"
        argv = [Path(argv[0]).name, *argv[1:]]
        self.calls.append(list(argv))
        if argv[:3] == ["ip", "-j", "addr"]:
            addrs = [{"ifname": DOCK, "addr_info": [{"family": "inet", "local": "192.0.2.4"}]},
                     {"ifname": WIFI, "addr_info": ([{"family": "inet", "local": "192.0.2.5"}]
                                                   if self.wifi_addr else [])}]
            return 0, json.dumps(addrs)
        if argv[:3] == ["ip", "-j", "route"]:
            routes = [{"dst": "default", "gateway": "192.0.2.1", "dev": WIFI, "metric": 600},
                      {"dst": "192.0.2.0/24", "dev": DOCK, "scope": "link", "metric": 100}]
            if self.dock_gateway:
                routes.append({"dst": "default", "gateway": "192.0.2.1", "dev": DOCK,
                               "metric": 20100})
            if self.wifi_lan_route:
                routes.append({"dst": self.wifi_dst, "dev": WIFI, "scope": "link",
                               "metric": 600})
            return 0, json.dumps(routes)
        if argv[0] == "ping":
            if self.ping_missing:
                return 127, "No such file or directory"
            self.pings += 1
            if self.gateway_answers or self.pings == self.answers_on_ping:
                return 0, ""
            return self.ping_rc, ""
        if argv[0] == "nmcli":
            if self.nmcli_rc:
                return self.nmcli_rc, "Error: Device not found."
            return 0, f"Device '{argv[-1]}' successfully disconnected."
        raise AssertionError(f"the watchdog ran something unexpected: {argv}")

    def actions(self) -> list[list[str]]:
        return [c for c in self.calls if c[0] == "nmcli"]


def _watchdog(wd, host: FakeHost, logs: list[str], **kw: Any) -> Any:
    return wd.Watchdog(run=host.command, sysfs=host.sys, state_dir=host.state,
                       log=logs.append, **kw)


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
    assert all(c[-1] == "192.0.2.1" for c in pings)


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
    assert "SyslogIdentifier=dock-watchdog" in unit
    assert "RuntimeDirectory=dock-watchdog" in unit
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


# -- review round 1 (Fable on #1288) ---------------------------------------------
def test_no_gateway_on_the_dock_is_not_acting(wd, tmp_path) -> None:
    """The confirmation must not fail open: with no default route on the dock
    there is nothing to ping, so nothing is proven."""
    host, logs = FakeHost(tmp_path, dock_gateway=False), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == []
    assert any("no gateway" in line for line in logs), logs


def test_ping_unavailable_is_not_acting(wd, tmp_path) -> None:
    """A missing ping (127) is not three failed pings."""
    host, logs = FakeHost(tmp_path, ping_missing=True), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == []
    assert any("ping unavailable" in line for line in logs), logs


def test_any_one_of_the_three_pings_answering_is_enough_to_leave_it(wd, tmp_path) -> None:
    """Kills PINGS=1: only the third ping answers."""
    host, logs = FakeHost(tmp_path, answers_on_ping=3), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == []
    assert host.pings == 3


def test_once_only_is_global_not_per_interface(wd, tmp_path) -> None:
    """Two cdc_ncm adapters: after one firing the other is left alone."""
    host, logs = FakeHost(tmp_path), []
    second = "usb-dock1"
    dev = host.sys / "class" / "net" / second / "device"
    dev.mkdir(parents=True)
    (dev / "driver").symlink_to(host.sys / "bus" / "drivers" / "cdc_ncm")
    w = _watchdog(wd, host, logs)
    w.handle(JAM)
    w.handle(JAM.replace(DOCK, second))
    assert host.actions() == [["nmcli", "device", "disconnect", DOCK]]


def test_a_failed_disconnect_leaves_no_marker(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path, nmcli_rc=10), []
    w = _watchdog(wd, host, logs)
    w.handle(JAM)
    assert not (host.state / "fired").exists()
    assert any("FAILED" in line for line in logs), logs
    host.nmcli_rc = 0
    w.handle(JAM)
    assert len(host.actions()) == 2, "it may try again after a failed disconnect"


def test_the_wireless_guard_holds_even_for_a_cdc_ncm_driver(wd, tmp_path) -> None:
    """Kills deleting the wireless guard: the fake Wi-Fi claims cdc_ncm, so
    only `is_wireless` stands between it and a disconnect."""
    host, logs = FakeHost(tmp_path, wifi_driver="cdc_ncm"), []
    _watchdog(wd, host, logs).handle(
        f"cdc_ncm 9-9.9:1.5 {WIFI}: NETDEV WATCHDOG: transmit queue 0 timed out")
    assert host.actions() == []
    assert any("wireless" in line for line in logs), logs


def test_phy80211_marks_an_interface_wireless_too(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path, wifi_driver="cdc_ncm", wifi_marker="phy80211"), []
    _watchdog(wd, host, logs).handle(
        f"cdc_ncm 9-9.9:1.5 {WIFI}: NETDEV WATCHDOG: transmit queue 0 timed out")
    assert host.actions() == []


def test_the_wifi_route_must_cover_the_docks_subnet(wd, tmp_path) -> None:
    """A Wi-Fi route to some other network is no fallback for the dock's LAN."""
    host, logs = FakeHost(tmp_path, wifi_dst="198.51.100.0/24"), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == []
    assert any("no Wi-Fi fallback" in line for line in logs), logs
    host2, logs2 = FakeHost(tmp_path / "b", wifi_dst="192.0.0.0/22"), []
    _watchdog(wd, host2, logs2).handle(JAM)
    assert host2.actions() == [["nmcli", "device", "disconnect", DOCK]], "a wider route covers it"


@pytest.mark.parametrize("name", ["", "-x", ".x", "a" * 16, "eth0\n", "eth0 ", "../x"])
def test_an_interface_name_outside_the_kernels_rules_is_refused(wd, name) -> None:
    assert not wd.valid_ifname(name)


@pytest.mark.parametrize("name", ["eth0", DOCK, "wlan-test0", "a" * 15])
def test_a_kernel_interface_name_is_accepted(wd, name) -> None:
    assert wd.valid_ifname(name)


def test_the_unit_is_hardened() -> None:
    unit = UNIT.read_text(encoding="utf-8")
    assert re.search(r"^CapabilityBoundingSet=CAP_NET_RAW$", unit, re.M)
    assert re.search(r"^RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET$", unit, re.M)
    assert re.search(r"^ProtectKernelTunables=yes$", unit, re.M)
    assert re.search(r"^ProtectKernelModules=yes$", unit, re.M)


# -- review round 2 (Fable's delta on 5af1fea7) ----------------------------------
@pytest.mark.parametrize("rc", [2, 3, 126])
def test_a_ping_that_errors_is_unavailable_not_silent(wd, tmp_path, rc) -> None:
    """Only exit 1 means no answer. 2 is ping's own error (a bind or
    permission failure): nothing was asked, so nothing is confirmed."""
    host, logs = FakeHost(tmp_path, ping_rc=rc), []
    _watchdog(wd, host, logs).handle(JAM)
    assert host.actions() == []
    assert any("ping unavailable" in line for line in logs), logs


def test_ping_is_ipv4_only_like_the_unit(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path), []
    _watchdog(wd, host, logs).handle(JAM)
    pings = [c for c in host.calls if c[0] == "ping"]
    assert pings and all("-4" in c for c in pings)


def test_a_repeated_refusal_is_logged_once_per_ten_minutes(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path, gateway_answers=True), []
    now = [1000.0]
    w = _watchdog(wd, host, logs, clock=lambda: now[0])
    w.handle(JAM)
    w.handle(JAM)
    now[0] += 599
    w.handle(JAM)
    assert sum("not acting" in line for line in logs) == 1, logs
    now[0] += 2
    w.handle(JAM)
    assert sum("not acting" in line for line in logs) == 2, logs


def test_a_firing_is_never_throttled(wd, tmp_path) -> None:
    host, logs = FakeHost(tmp_path), []
    now = [1000.0]
    w = _watchdog(wd, host, logs, clock=lambda: now[0])
    w.handle(JAM)
    w.rearm(DOCK)
    w.handle(JAM)
    assert sum("FIRED" in line for line in logs) == 2, logs


def test_a_missing_tool_is_refused_at_startup(wd, tmp_path) -> None:
    """Not "no gateway" forever: the service says what is missing and stops,
    and the unit does not restart it in a loop."""
    logs: list[str] = []
    missing = wd.missing_tools(exists=lambda path: not path.endswith("/nmcli"))
    assert missing == ["/usr/bin/nmcli"]
    assert wd.missing_tools(exists=lambda path: True) == []
    assert wd.EX_CONFIG == 78
    assert re.search(r"^RestartPreventExitStatus=78$", UNIT.read_text(encoding="utf-8"), re.M)
    del logs
