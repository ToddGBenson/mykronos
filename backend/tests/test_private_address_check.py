"""No home-network detail in this public repository (TheHub #63037).

`scripts/check_private_addresses.py` fails on a private IPv4 address or a
Windows profile path that `scripts/private-address-allowlist.toml` does not
cover. The `secret-hygiene` job in backend-pr.yml, a required check, runs it
over the tree and over each pull request's commit messages, title and body.

Every private value below is assembled at run time ("192.168." + ...), so
this file is clean under the check it tests.

Standard library and pytest only: `secret-hygiene` runs this file with
`--noconftest` and nothing else installed.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "check_private_addresses.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_private_addresses", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


cpa = _load()

C = "192.168."  # the block every consumer router hands out
T = "172."
TEN = "10."


ALLOWLIST_TEXT = (REPO_ROOT / "scripts" / "private-address-allowlist.toml").read_text(
    encoding="utf-8"
)


def hits(text: str, path: str | None = "backend/mykronos/x.py") -> list:
    return cpa.scan_text(text, path, cpa.load_allowlist())


# -- The tree ---------------------------------------------------------------


def test_the_tree_has_no_private_address_or_profile_path() -> None:
    """The scrub, held: red on main at 9651fc91 (267 hits), green after it."""
    allow = cpa.load_allowlist()
    found = cpa.scan_tree(REPO_ROOT, allow)
    assert not found, "\n".join(str(h) for h in found)
    assert not cpa.unused_entries(allow), [e.label for e in cpa.unused_entries(allow)]


# -- Addresses --------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"curl http://{C}7.7:5000/v2/_catalog",
        f"-LanCidr {C}7.7/32",
        f"Denying {C}7.0/24",
        f"`{C}7/24`",  # three-octet shorthand
        f"the {C}7.x hosts",
        f"{TEN}9.9.4",
        f"ping {T}20.1.1",
        f"{T}31.255.1/24",
    ],
)
def test_a_private_address_outside_the_allowlist_fails(text: str) -> None:
    assert len(hits(text)) == 1


def test_a_hit_is_masked_in_the_report() -> None:
    """CI logs here are public: the report must not republish the address."""
    (hit,) = hits(f"x = '{C}7.42'")
    assert str(hit) == "backend/mykronos/x.py:1: private address 192.168.x.x"
    assert f"{C}7.42" not in str(hit)


@pytest.mark.parametrize(
    "text",
    [
        "192.0.2.10:5000",  # RFC 5737, the placeholder default
        "198.51.100.7/24",
        "203.0.113.0/24",
        "2001:db8::1",  # RFC 3849
        f"{TEN}0.0.0/8 and {T}16.0.0/12 and {C}0.0/16",  # the blocks, exactly
        f"http://{C}65.254:8100",  # Docker Desktop's host gateway
        "eslint 9.39.5 -> 10.8.1. `npm ci` PASSES",
        "espree-10.4.0.tgz",
        "build 10.0.19041.1",
        "x1.10.0.0.5",
        "127.0.0.1:8100 and 169.254.0.1",
    ],
)
def test_documentation_ranges_blocks_and_version_strings_pass(text: str) -> None:
    assert hits(text) == []


def test_a_narrower_prefix_inside_a_block_is_not_the_block() -> None:
    assert len(hits(f"{C}0.0/24")) == 1
    assert len(hits(f"{C}0.0/17")) == 1


def test_test_ranges_apply_to_test_paths_only() -> None:
    text = f"probe {TEN}0.0.5 and {T}16.20.30"
    assert hits(text, "backend/tests/test_x.py") == []
    assert hits(text, "frontend/__tests__/x.test.ts") == []
    assert hits(text, "deploy/mykronos/tests/X.Tests.ps1") == []
    assert len(hits(text, "backend/mykronos/x.py")) == 2
    assert len(hits(text, "docs/x.md")) == 2


def test_stdin_text_gets_only_the_every_path_entries() -> None:
    """Commit messages and pull request text are not test files."""
    assert len(hits(f"fixed {TEN}0.0.5", None)) == 1
    assert hits(f"via {C}65.254", None) == []


# -- Profile paths ----------------------------------------------------------


#: A person's account name, joined on at run time like the addresses above.
WHO = "some" + "one"


@pytest.mark.parametrize(
    "text",
    [
        "C:\\Users\\" + WHO + "\\Documents\\Projects\\mykronos",
        '"C:\\\\Users\\\\' + WHO + '\\\\.cloudflared\\\\config.yml"',
        "c:/users/" + WHO + "/x",
        "cd /c/Users/" + WHO + "/Documents",
        "/mnt/c/Users/" + WHO + "/AppData",
    ],
)
def test_a_profile_path_fails_and_is_masked(text: str) -> None:
    (hit,) = hits(text)
    assert "someone" not in str(hit)
    assert hit.kind == "profile path"


@pytest.mark.parametrize(
    "text",
    [
        r"$env:USERPROFILE\Documents\Projects\mykronos",
        r"%USERPROFILE%\.ssh",
        r"C:\Users\<deploy-user>\.ssh\authorized_keys",
        r"C:\Users\Public\Desktop",
        r"C:\Users\example\.cloudflared\config.yml",
        "https://example.com/c/users/list",
    ],
)
def test_placeholders_and_shared_profiles_pass(text: str) -> None:
    assert hits(text) == []


# -- The allow-list ---------------------------------------------------------


def test_an_unused_entry_fails(tmp_path: Path) -> None:
    p = tmp_path / "allow.toml"
    p.write_text(
        ALLOWLIST_TEXT
        + f'\n[[allow]]\nnetwork = "{TEN}200.0.0/16"\npaths = ["*"]\nreason = "nothing"\n',
        encoding="utf-8",
    )
    allow = cpa.load_allowlist(p)
    (tmp_path / "a.txt").write_text("nothing private here\n", encoding="utf-8")
    assert cpa.scan_tree(tmp_path, allow, files=["a.txt"]) == []
    assert f"{TEN}200.0.0/16" in [e.label for e in cpa.unused_entries(allow)]


@pytest.mark.parametrize(
    "entry, why",
    [
        ('network = "8.8.8.0/24"\npaths = ["*"]\nreason = "x"', "not inside a private block"),
        (f'network = "{TEN}1.0.0/16"\npaths = ["*"]', "no reason"),
        (f'network = "{TEN}1.0.0/16"\nreason = "x"', "names no paths"),
    ],
)
def test_a_malformed_entry_is_refused(tmp_path: Path, entry: str, why: str) -> None:
    p = tmp_path / "allow.toml"
    p.write_text(f"[[allow]]\n{entry}\n", encoding="utf-8")
    with pytest.raises(cpa.AllowlistError, match=why):
        cpa.load_allowlist(p)
    assert cpa.main(["--root", str(tmp_path), "--allowlist", str(p)]) == 2


def test_every_entry_has_a_reason() -> None:
    for entry in cpa.load_allowlist().entries:
        assert len(entry.reason) > 20, entry.label
