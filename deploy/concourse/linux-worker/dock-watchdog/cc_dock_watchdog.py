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
  time) through it, three times, and leaves an adapter that still answers;
- it acts only when the Wi-Fi has an address and a LAN route of its own to
  fall back to;
- its one action is `nmcli device disconnect <if>`, which also stops
  NetworkManager from re-activating the device until a human reconnects it;
- it acts once per interface until re-armed (`rearm <if>`), with the state
  in /run, so a service restart does not re-arm it and a reboot does.

Every decision is logged to stdout, which the systemd unit sends to journald
under the identifier cc-dock-watchdog. It touches no container, volume or
wireless interface. Standard library only; run with `python3 -I`.

Usage:
  cc_dock_watchdog.py                 follow the kernel log (the service)
  cc_dock_watchdog.py dry-fire <if>   act now, skipping only the gateway check
  cc_dock_watchdog.py rearm <if>      clear the once-only state and reconnect
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

DRIVER = "cdc_ncm"
STATE_DIR = Path("/run/cc-dock-watchdog")
PINGS = 3

# "<driver> <bus> <if>: NETDEV WATCHDOG: ... transmit queue N timed out ..."
_NEW = re.compile(r"(?:^|\s)(?P<driver>[\w-]+) \S+ (?P<ifname>[\w.-]+): NETDEV WATCHDOG:"
                  r".*transmit queue \d+ timed out")
# "NETDEV WATCHDOG: <if> (<driver>): transmit queue N timed out"
_OLD = re.compile(r"NETDEV WATCHDOG: (?P<ifname>[\w.-]+) \((?P<driver>[\w-]+)\): "
                  r"transmit queue \d+ timed out")
_IFNAME = re.compile(r"^[\w.-]{1,15}$")

Runner = Callable[[list[str]], "tuple[int, str]"]


def jammed_interface(line: str) -> tuple[str, str] | None:
    """(interface, driver) for a kernel transmit-timeout line, else None. Pure."""
    for pattern in (_NEW, _OLD):
        m = pattern.search(line)
        if m and _IFNAME.match(m.group("ifname")):
            return m.group("ifname"), m.group("driver")
    return None


def _run(argv: list[str]) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)
    return r.returncode, r.stdout


class Watchdog:
    def __init__(self, run: Runner = _run, sysfs: Path = Path("/sys"),
                 state_dir: Path = STATE_DIR, log: Callable[[str], None] = print) -> None:
        self.run, self.sysfs, self.state_dir, self.log = run, sysfs, state_dir, log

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
        return (self._net(ifname) / "wireless").is_dir()

    def _json(self, argv: list[str]) -> list[dict]:
        rc, out = self.run(argv)
        if rc != 0:
            return []
        try:
            data = json.loads(out or "[]")
        except ValueError:
            return []
        return data if isinstance(data, list) else []

    def wifi_fallback(self) -> str | None:
        """A wireless interface with an IPv4 address and a LAN (non-default)
        route of its own, or None."""
        addrs = self._json(["ip", "-j", "addr"])
        routes = self._json(["ip", "-j", "route"])
        for entry in addrs:
            name = str(entry.get("ifname", ""))
            if not name or not self.is_wireless(name):
                continue
            has_v4 = any(a.get("family") == "inet" for a in entry.get("addr_info") or [])
            has_lan = any(r.get("dev") == name and r.get("dst") != "default" for r in routes)
            if has_v4 and has_lan:
                return name
        return None

    def gateway_of(self, ifname: str) -> str | None:
        for r in self._json(["ip", "-j", "route"]):
            if r.get("dev") == ifname and r.get("dst") == "default" and r.get("gateway"):
                return str(r["gateway"])
        return None

    def gateway_answers(self, ifname: str) -> bool | None:
        """True or False, or None when there is no gateway to ask."""
        gw = self.gateway_of(ifname)
        if gw is None:
            return None
        for _ in range(PINGS):
            rc, _out = self.run(["ping", "-c", "1", "-W", "2", "-I", ifname, gw])
            if rc == 0:
                return True
        return False

    # -- once-only state ---------------------------------------------------------
    def _marker(self, ifname: str) -> Path:
        return self.state_dir / f"fired-{ifname}"

    def fired(self, ifname: str) -> bool:
        return self._marker(ifname).exists()

    def rearm(self, ifname: str) -> None:
        self._marker(ifname).unlink(missing_ok=True)
        self.log(f"cc-dock-watchdog: re-armed for {ifname}")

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
        if not _IFNAME.match(ifname):
            self.log(f"cc-dock-watchdog: not acting: {ifname!r} is not an interface name")
            return
        driver = self.driver_of(ifname)
        if driver != DRIVER:
            self.log(f"cc-dock-watchdog: not acting on {ifname}: its driver is "
                     f"{driver or 'unknown'}, not {DRIVER}")
            return
        if self.is_wireless(ifname):
            self.log(f"cc-dock-watchdog: not acting on {ifname}: it is wireless")
            return
        if self.fired(ifname):
            self.log(f"cc-dock-watchdog: not acting on {ifname}: already fired; "
                     "re-arm to act again")
            return
        if check_gateway:
            answers = self.gateway_answers(ifname)
            if answers:
                self.log(f"cc-dock-watchdog: not acting on {ifname}: its gateway still "
                         "answers through it")
                return
        wifi = self.wifi_fallback()
        if wifi is None:
            self.log(f"cc-dock-watchdog: not acting on {ifname}: no Wi-Fi fallback (no "
                     "wireless interface with an address and a LAN route); disconnecting "
                     "would leave the host offline")
            return
        rc, out = self.run(["nmcli", "device", "disconnect", ifname])
        if rc != 0:
            self.log(f"cc-dock-watchdog: FAILED to disconnect {ifname} (nmcli exit {rc}): "
                     f"{out.strip()[:200]}")
            return
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._marker(ifname).write_text(why + "\n", encoding="utf-8")
        self.log(f"cc-dock-watchdog: FIRED: disconnected {ifname} ({DRIVER}) after {why}; "
                 f"the LAN now falls back to {wifi}. Re-arm: cc_dock_watchdog.py rearm {ifname}")

    # -- the service -------------------------------------------------------------
    def follow(self) -> int:
        self.log(f"cc-dock-watchdog: watching the kernel log for {DRIVER} transmit timeouts")
        proc = subprocess.Popen(["journalctl", "-k", "-f", "-n", "0", "-o", "cat"],
                                stdout=subprocess.PIPE, text=True)
        assert proc.stdout is not None
        for line in proc.stdout:
            self.handle(line.rstrip("\n"))
        return proc.wait() or 1  # journalctl never ends on its own: let systemd restart us


def main(argv: list[str]) -> int:
    wd = Watchdog(log=lambda msg: print(msg, flush=True))
    if not argv:
        return wd.follow()
    if len(argv) == 2 and argv[0] == "dry-fire":
        wd.dry_fire(argv[1])
        return 0 if wd.fired(argv[1]) else 1
    if len(argv) == 2 and argv[0] == "rearm":
        wd.rearm(argv[1])
        rc, out = wd.run(["nmcli", "device", "connect", argv[1]])
        print(out.strip(), flush=True)
        return rc
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
