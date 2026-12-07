#!/usr/bin/env python3
"""Disconnect a jammed USB Ethernet dock so the LAN falls back to the Wi-Fi (TheHub #63035).

The worker host's USB Ethernet dock (driver cdc_ncm) jams: the kernel logs
"NETDEV WATCHDOG: ... transmit queue 0 timed out" and the adapter passes
nothing. NetworkManager demotes its default route but keeps its LAN route
ahead of the Wi-Fi's, so the Concourse workers cannot reach the TSA and
stall until a human disconnects the adapter. This does that, safely:

- it reads the kernel log (`journalctl -k -f`) and acts only on a transmit
  timeout of an interface whose driver, read from sysfs, is cdc_ncm and which
  is not wireless;
- it first pings the interface's own gateway (read from the routes at run
  time) through it, up to three times, and leaves an adapter that answers
  any of them. No gateway to ask, or no ping to ask with, proves nothing, so
  it does not act (it fails closed);
- it acts only when a Wi-Fi interface has an address and a route that covers
  the dock's own LAN subnet, so the LAN really has somewhere to go;
- its one action is `nmcli device disconnect <if>`, which also stops
  NetworkManager from re-activating the device until a human reconnects it;
- it acts ONCE (one marker for the host, not per interface) until re-armed,
  with the state in /run, so a service restart does not re-arm it and a
  reboot does. A failed disconnect leaves no marker.

Every decision is logged to stdout, which the systemd unit sends to journald
under the identifier dock-watchdog. It touches no container, volume or
wireless interface. Standard library only; run with `python3 -I`. Commands
run by absolute path.

Usage:
  dock_watchdog.py                 follow the kernel log (the service)
  dock_watchdog.py dry-fire <if>   act now, skipping only the gateway check
  dock_watchdog.py rearm <if>      clear the once-only state and reconnect <if>
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

DRIVER = "cdc_ncm"
STATE_DIR = Path("/run/dock-watchdog")
MARKER = "fired"
PINGS = 3
THROTTLE_S = 600   # a repeated refusal is logged once per 10 minutes per reason
EX_CONFIG = 78     # a tool is missing; the unit's RestartPreventExitStatus stops the loop
IP, PING = "/usr/bin/ip", "/usr/bin/ping"
NMCLI, JOURNALCTL = "/usr/bin/nmcli", "/usr/bin/journalctl"

# "<driver> <bus> <if>: NETDEV WATCHDOG: ... transmit queue N timed out ..."
_NEW = re.compile(r"(?:^|\s)(?P<driver>[\w-]+) \S+ (?P<ifname>[\w.-]+): NETDEV WATCHDOG:"
                  r".*transmit queue \d+ timed out")
# "NETDEV WATCHDOG: <if> (<driver>): transmit queue N timed out"
_OLD = re.compile(r"NETDEV WATCHDOG: (?P<ifname>[\w.-]+) \((?P<driver>[\w-]+)\): "
                  r"transmit queue \d+ timed out")
# The kernel's own rule, narrowed: 1 to 15 characters, no leading '-' or '.'.
_IFNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z")

Runner = Callable[[list[str]], "tuple[int, str]"]


def valid_ifname(name: str) -> bool:
    return bool(_IFNAME.match(name))


def jammed_interface(line: str) -> tuple[str, str] | None:
    """(interface, driver) for a kernel transmit-timeout line, else None. Pure."""
    for pattern in (_NEW, _OLD):
        m = pattern.search(line)
        if m and valid_ifname(m.group("ifname")):
            return m.group("ifname"), m.group("driver")
    return None


def _run(argv: list[str]) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    except FileNotFoundError as exc:
        return 127, str(exc)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 126, str(exc)
    return r.returncode, r.stdout


def missing_tools(exists: Callable[[str], bool] = os.path.exists) -> list[str]:
    """The commands the watchdog needs that are not where it runs them."""
    return [p for p in (IP, PING, NMCLI) if not exists(p)]


def _network(dst: object) -> ipaddress.IPv4Network | None:
    try:
        net = ipaddress.ip_network(str(dst), strict=False)
    except ValueError:
        return None
    return net if isinstance(net, ipaddress.IPv4Network) else None


class Watchdog:
    def __init__(self, run: Runner = _run, sysfs: Path = Path("/sys"),
                 state_dir: Path = STATE_DIR, log: Callable[[str], None] = print,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.run, self.sysfs, self.state_dir, self.log = run, sysfs, state_dir, log
        self.clock = clock
        self._said: dict[str, float] = {}

    def _refuse(self, reason: str, message: str) -> None:
        """A refusal or failure, logged once per THROTTLE_S per reason."""
        now = self.clock()
        last = self._said.get(reason)
        if last is not None and now - last < THROTTLE_S:
            return
        self._said[reason] = now
        self.log(message)

    # -- the host, read --------------------------------------------------------
    def _net(self, ifname: str) -> Path:
        return self.sysfs / "class" / "net" / ifname

    def driver_of(self, ifname: str) -> str | None:
        link = self._net(ifname) / "device" / "driver"
        try:
            return link.resolve(strict=True).name
        except OSError:
            return None

    def is_wireless(self, ifname: str) -> bool:
        net = self._net(ifname)
        return (net / "wireless").exists() or (net / "phy80211").exists()

    def _json(self, argv: list[str]) -> list[dict]:
        rc, out = self.run(argv)
        if rc != 0:
            return []
        try:
            data = json.loads(out or "[]")
        except ValueError:
            return []
        return data if isinstance(data, list) else []

    def _routes(self) -> list[dict]:
        return self._json([IP, "-j", "route"])

    def lan_of(self, ifname: str, routes: list[dict]) -> list[ipaddress.IPv4Network]:
        nets = [_network(r.get("dst")) for r in routes
                if r.get("dev") == ifname and r.get("dst") != "default"]
        return [n for n in nets if n is not None]

    def wifi_fallback(self, dock: str) -> str | None:
        """A wireless interface with an IPv4 address and a route covering every
        LAN subnet the dock routes, or None."""
        routes = self._routes()
        dock_lans = self.lan_of(dock, routes)
        if not dock_lans:
            return None
        for entry in self._json([IP, "-j", "addr"]):
            name = str(entry.get("ifname", ""))
            if not name or not self.is_wireless(name):
                continue
            if not any(a.get("family") == "inet" for a in entry.get("addr_info") or []):
                continue
            wifi_lans = self.lan_of(name, routes)
            if all(any(d.subnet_of(w) for w in wifi_lans) for d in dock_lans):
                return name
        return None

    def gateway_of(self, ifname: str) -> str | None:
        for r in self._routes():
            if r.get("dev") == ifname and r.get("dst") == "default" and r.get("gateway"):
                return str(r["gateway"])
        return None

    def gateway_check(self, ifname: str) -> str:
        """'answers', 'silent', 'no gateway' or 'ping unavailable'."""
        gw = self.gateway_of(ifname)
        if gw is None:
            return "no gateway"
        for _ in range(PINGS):
            rc, _out = self.run([PING, "-4", "-c", "1", "-W", "2", "-I", ifname, gw])
            if rc == 0:
                return "answers"
            if rc != 1:   # only 1 is "no answer"; 2 is ping's own error, 126/127 no ping
                return "ping unavailable"
        return "silent"

    # -- once-only state: one marker for the host --------------------------------
    def _marker(self) -> Path:
        return self.state_dir / MARKER

    def fired(self) -> bool:
        return self._marker().exists()

    def rearm(self, ifname: str) -> None:
        self._marker().unlink(missing_ok=True)
        self.log(f"dock-watchdog: re-armed (for {ifname})")

    # -- the decision ------------------------------------------------------------
    def handle(self, line: str) -> None:
        found = jammed_interface(line)
        if found is None:
            return
        ifname, _claimed = found
        self._act(ifname, check_gateway=True, why="transmit timeout in the kernel log")

    def dry_fire(self, ifname: str) -> None:
        self._act(ifname, check_gateway=False, why="dry-fire (gateway check skipped)")

    def _act(self, ifname: str, *, check_gateway: bool, why: str) -> None:
        if not valid_ifname(ifname):
            self._refuse(f"name:{ifname}",
                         f"dock-watchdog: not acting: {ifname!r} is not an interface name")
            return
        driver = self.driver_of(ifname)
        if driver != DRIVER:
            self._refuse(f"driver:{ifname}",
                         f"dock-watchdog: not acting on {ifname}: its driver is "
                         f"{driver or 'unknown'}, not {DRIVER}")
            return
        if self.is_wireless(ifname):
            self._refuse(f"wireless:{ifname}",
                         f"dock-watchdog: not acting on {ifname}: it is wireless")
            return
        if self.fired():
            self._refuse(f"fired:{ifname}",
                         f"dock-watchdog: not acting on {ifname}: already fired; "
                         "re-arm to act again")
            return
        if check_gateway:
            verdict = self.gateway_check(ifname)
            if verdict == "answers":
                self._refuse(f"answers:{ifname}",
                             f"dock-watchdog: not acting on {ifname}: its gateway still "
                             "answers through it")
                return
            if verdict in ("no gateway", "ping unavailable"):
                self._refuse(f"{verdict}:{ifname}",
                             f"dock-watchdog: not acting on {ifname}: {verdict}, so the jam "
                             "is not confirmed")
                return
        wifi = self.wifi_fallback(ifname)
        if wifi is None:
            self._refuse(f"fallback:{ifname}",
                         f"dock-watchdog: not acting on {ifname}: no Wi-Fi fallback (no "
                         "wireless interface with an address and a route covering the dock's "
                     "LAN); disconnecting would leave the host offline")
            return
        rc, out = self.run([NMCLI, "device", "disconnect", ifname])
        if rc != 0:
            self._refuse(f"failed:{ifname}",
                         f"dock-watchdog: FAILED to disconnect {ifname} (nmcli exit {rc}): "
                         f"{out.strip()[:200]}")
            return
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._marker().write_text(f"{ifname}: {why}\n", encoding="utf-8")
        self.log(f"dock-watchdog: FIRED: disconnected {ifname} ({DRIVER}) after {why}; "
                 f"the LAN now falls back to {wifi}. Re-arm: dock_watchdog.py rearm {ifname}")

    # -- the service -------------------------------------------------------------
    def follow(self) -> int:
        self.log(f"dock-watchdog: watching the kernel log for {DRIVER} transmit timeouts")
        proc = subprocess.Popen([JOURNALCTL, "-k", "-f", "-n", "0", "-o", "cat"],
                                stdout=subprocess.PIPE, text=True)
        assert proc.stdout is not None
        for line in proc.stdout:
            self.handle(line.rstrip("\n"))
        return proc.wait() or 1  # journalctl never ends on its own: let systemd restart us


def main(argv: list[str]) -> int:
    wd = Watchdog(log=lambda msg: print(msg, flush=True))
    missing = missing_tools()
    if missing:
        print(f"dock-watchdog: refusing to start: missing {', '.join(missing)}", flush=True)
        return EX_CONFIG
    if not argv:
        return wd.follow()
    if len(argv) == 2 and argv[0] in ("dry-fire", "rearm") and not valid_ifname(argv[1]):
        print(f"not an interface name: {argv[1]!r}", file=sys.stderr)
        return 2
    if len(argv) == 2 and argv[0] == "dry-fire":
        wd.dry_fire(argv[1])
        return 0 if wd.fired() else 1
    if len(argv) == 2 and argv[0] == "rearm":
        wd.rearm(argv[1])
        rc, out = wd.run([NMCLI, "device", "connect", argv[1]])
        print(out.strip(), flush=True)
        return rc
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
