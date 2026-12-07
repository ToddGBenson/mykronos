"""No home-network detail in this public repository (TheHub #63037).

The tree carried the hub host's LAN address in about 230 places, its firewall
layout, and the operator's Windows profile path in seven scripts. None of it
was a secret, and all of it was a map of a home network published next to the
code that runs on it. This check keeps the scrub true:

* **Private IPv4 addresses.** Any address or prefix in 10.0.0.0/8,
  172.16.0.0/12 or 192.168.0.0/16 fails, unless an entry in
  `scripts/private-address-allowlist.toml` covers it, for that path. Covers
  dotted quads with or without a `/prefix`, and the three-octet shorthand
  (`a.b.c/24`, `a.b.c.x`) that a full-address pattern misses.
* **Windows profile paths.** `C:\\Users\\<name>`, `/c/Users/<name>` and
  `/mnt/c/Users/<name>` fail for any `<name>` the allow-list does not name.
  `$env:USERPROFILE`, `%USERPROFILE%` and `<placeholder>` forms never match.

Documentation ranges (RFC 5737: 192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24; RFC 3849 for IPv6) are not private and need no entry. Use
them for examples and fixtures.

**The log never repeats what it found.** This repository's CI logs are public,
so a hit is printed masked (`192.168.x.x`, `C:\\Users\\***`) with its file and
line: enough to find it, not enough to republish it.

    python scripts/check_private_addresses.py            # the tracked tree
    git log --format=%B A..B | python scripts/check_private_addresses.py --stdin

`--stdin` checks text that is not a file, such as commit messages and a pull
request's title and body: only the allow-list entries that apply to every path
apply there.

Exit 0 when clean, 1 on any hit or on an allow-list entry that matches nothing
(an entry nothing needs is a hole waiting for a real address), 2 when the
allow-list cannot be read.

Standard library only: the `secret-hygiene` job installs nothing but pytest.
"""

from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST = REPO_ROOT / "scripts" / "private-address-allowlist.toml"

PRIVATE_BLOCKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
#: A dotted quad, optionally with a prefix length. Not preceded by a digit or a
#: dot (so `1.10.0.0.5` is not read from its tail), not followed by one more
#: digit or `.digit` (so a version string `10.2.3.4.5` is not either).
_QUAD = re.compile(
    rf"(?<![\d.])({_OCTET}\.{_OCTET}\.{_OCTET}\.{_OCTET})(?:/(3[0-2]|[12]?\d))?(?![\d]|\.\d)"
)
#: Three octets then a prefix or a wildcard host: `a.b.c/24`, `a.b.c.x`.
#: Only the 192.168 and 172.16/12 blocks: `10.4.0.` is how half of npm's
#: version strings start.
_SHORT = re.compile(
    rf"(?<![\d.])((?:192\.168|172\.(?:1[6-9]|2\d|3[01]))\.{_OCTET})"
    r"(?:/(3[0-2]|[12]?\d)|\.(?:x|\*)(?![\w]))"
)
#: A Windows profile path, in the three spellings a script or a log uses.
_PROFILE = re.compile(
    r"(?i)(?:\b[a-z]:[\\/]{1,2}|/mnt/c/|(?<![\w.])/c/)users[\\/]{1,2}([^\\/\s'\"`<>$%*?|:;,)\]}]+)"
)


@dataclass(frozen=True)
class Entry:
    network: ipaddress.IPv4Network | None
    exact: str | None
    paths: tuple[str, ...]
    reason: str

    def applies_to(self, path: str | None) -> bool:
        if path is None:
            return self.paths == ("*",)
        return any(fnmatch.fnmatchcase(path, pattern) for pattern in self.paths)

    @property
    def label(self) -> str:
        return self.exact or str(self.network)


@dataclass
class Allowlist:
    entries: list[Entry]
    profile_names: frozenset[str]
    skip_paths: tuple[str, ...]
    used: set[int] = field(default_factory=set)


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    kind: str
    shown: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.kind} {self.shown}"


class AllowlistError(ValueError):
    """The allow-list file is missing or malformed."""


def load_allowlist(path: Path = ALLOWLIST) -> Allowlist:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise AllowlistError(f"cannot read {path}: {exc}") from exc
    entries = []
    for i, raw in enumerate(data.get("allow", [])):
        reason = str(raw.get("reason", "")).strip()
        if not reason:
            raise AllowlistError(f"allow entry {i} has no reason")
        paths = tuple(raw.get("paths") or ())
        if not paths:
            raise AllowlistError(f"allow entry {i} names no paths (use [\"*\"] for every path)")
        exact = raw.get("exact")
        network = None
        if exact is None:
            try:
                network = ipaddress.ip_network(str(raw["network"]), strict=True)
            except (KeyError, ValueError) as exc:
                raise AllowlistError(f"allow entry {i}: {exc}") from exc
            if not isinstance(network, ipaddress.IPv4Network) or not _is_private(network):
                raise AllowlistError(f"allow entry {i}: {network} is not inside a private block")
        entries.append(Entry(network, None if exact is None else str(exact), paths, reason))
    return Allowlist(
        entries=entries,
        profile_names=frozenset(n.lower() for n in data.get("profile_names", [])),
        skip_paths=tuple(data.get("skip_paths", [])),
    )


def _is_private(network: ipaddress.IPv4Network) -> bool:
    return any(network.subnet_of(block) for block in PRIVATE_BLOCKS)


def _mask_ip(text: str) -> str:
    first, second = text.split(".")[:2]
    return f"{first}.{second}.x.x"


def scan_text(text: str, path: str | None, allow: Allowlist) -> list[Hit]:
    """Every hit in `text`. `path` None means text that is not a file."""
    shown_path = path if path is not None else "<stdin>"
    hits: list[Hit] = []
    for number, line in enumerate(text.splitlines(), 1):
        for literal, network in _networks(line):
            if not _is_private(network):
                continue
            if _allowed(literal, network, path, allow):
                continue
            hits.append(Hit(shown_path, number, "private address", _mask_ip(literal)))
        for match in _PROFILE.finditer(line):
            name = match.group(1).strip(".")
            if not name or name.lower() in allow.profile_names:
                continue
            hits.append(Hit(shown_path, number, "profile path", "<drive>/Users/***"))
    return hits


def _networks(line: str) -> Iterable[tuple[str, ipaddress.IPv4Network]]:
    for match in _QUAD.finditer(line):
        address, prefix = match.group(1), match.group(2)
        literal = match.group(0)
        yield literal, ipaddress.ip_network(f"{address}/{prefix or 32}", strict=False)
    for match in _SHORT.finditer(line):
        three, prefix = match.group(1), match.group(2)
        literal = match.group(0)
        yield literal, ipaddress.ip_network(f"{three}.0/{prefix or 24}", strict=False)


def _allowed(
    literal: str, network: ipaddress.IPv4Network, path: str | None, allow: Allowlist
) -> bool:
    for index, entry in enumerate(allow.entries):
        if not entry.applies_to(path):
            continue
        if entry.exact is not None:
            ok = literal == entry.exact
        else:
            assert entry.network is not None
            ok = network.subnet_of(entry.network)
        if ok:
            allow.used.add(index)
            return True
    return False


def tracked_files(root: Path) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    ).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def scan_tree(root: Path, allow: Allowlist, files: Sequence[str] | None = None) -> list[Hit]:
    hits: list[Hit] = []
    for rel in files if files is not None else tracked_files(root):
        if any(fnmatch.fnmatchcase(rel, pattern) for pattern in allow.skip_paths):
            continue
        try:
            data = (root / rel).read_bytes()
        except OSError:
            continue  # deleted in the working tree, a submodule, a broken link
        if b"\0" in data[:8192]:
            continue  # binary
        hits.extend(scan_text(data.decode("utf-8", errors="replace"), rel, allow))
    return hits


def unused_entries(allow: Allowlist) -> list[Entry]:
    return [e for i, e in enumerate(allow.entries) if i not in allow.used]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--allowlist", type=Path, default=None)
    parser.add_argument(
        "--stdin", action="store_true", help="check text on stdin instead of the tree"
    )
    args = parser.parse_args(argv)
    try:
        allow = load_allowlist(args.allowlist or args.root / "scripts" / ALLOWLIST.name)
    except AllowlistError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.stdin:
        hits = scan_text(sys.stdin.read(), None, allow)
        unused: list[Entry] = []
    else:
        hits = scan_tree(args.root, allow)
        unused = unused_entries(allow)

    for hit in hits:
        print(hit)
    for entry in unused:
        where = ", ".join(entry.paths)
        print(f"allow-list entry {entry.label} ({where}) matches nothing: remove it")
    if hits or unused:
        print(
            f"\n{len(hits)} private address or profile path hit(s), {len(unused)} unused "
            "allow-list entr(y/ies). Use a documentation range (192.0.2.0/24, "
            "198.51.100.0/24, 203.0.113.0/24) for examples, read real addresses from "
            "the operator's config, and write profile paths as $env:USERPROFILE. "
            "See scripts/private-address-allowlist.toml.",
        )
        return 1
    print("No private address or profile path outside the allow-list.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
