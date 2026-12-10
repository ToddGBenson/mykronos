"""Every Dockerfile FROM names its base image by digest (TheHub #61634).

A floating tag means a rebuild can pick up a different base image than the one
that was scanned, and nothing records which one shipped. `check_pinned_ref.py`
covers the runner refs and `test_patchwork_base_image` the generator; this
walks every Dockerfile in the repository, as `test_dockerfile_syntax` does.

A FROM is pinned when it carries `@sha256:`, names an earlier stage, is
`scratch`, or is `${ARG}` where the ARG's default carries a digest. An ARG with
no default is a build argument the caller supplies; those Dockerfiles are
listed in BUILD_ARG_FROMS, and the test fails if a new one appears unlisted.

Dependabot's `docker` ecosystem is what rolls the digests forward, so the
backend and frontend entries are checked too: without them a pin only ages.
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

import pytest
import yaml

from tests.test_dockerfile_syntax import DOCKERFILES, REPO_ROOT, logical_instructions

# Dockerfiles whose FROM is a build argument with no default: the image
# refresh job passes a digest-pinned reference when it builds them.
BUILD_ARG_FROMS = {
    "deploy/images/apk-upgrade/Dockerfile": "BASE_IMAGE",
    "deploy/images/apt-upgrade/Dockerfile": "BASE_IMAGE",
    # TheHub #62655: its recipe's base is digest-pinned in the concourse
    # compose file, and the pipelines pin the built image by digest.
    "deploy/images/ci-tools/Dockerfile": "BASE_IMAGE",
    # TheHub #62689: the same, for the ci-scan recipe.
    "deploy/images/ci-scan/Dockerfile": "BASE_IMAGE",
}

_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\b")


def _rel(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def unpinned_froms(text: str, rel: str = "") -> list[str]:
    """Readable messages for each FROM in `text` that has no digest."""
    problems: list[str] = []
    stages: set[str] = set()
    arg_defaults: dict[str, str] = {}
    seen_from = False
    for number, instruction in logical_instructions(text):
        word, _, rest = instruction.partition(" ")
        keyword = word.upper()
        if keyword == "ARG" and not seen_from:
            name, eq, value = rest.strip().partition("=")
            arg_defaults[name.strip()] = value.strip().strip("\"'") if eq else ""
            continue
        if keyword != "FROM":
            continue
        seen_from = True
        tokens = [t for t in rest.split() if not t.startswith("--")]
        image = tokens[0]
        is_named = len(tokens) >= 3 and tokens[1].upper() == "AS"
        stage = tokens[2].lower() if is_named else ""
        ref = re.fullmatch(r"\$\{(\w+)\}|\$(\w+)", image)
        if image.lower() == "scratch" or image.lower() in stages:
            pass
        elif ref:
            arg = ref.group(1) or ref.group(2)
            default = arg_defaults.get(arg, "")
            pinned_default = bool(default) and bool(_DIGEST.search(default))
            listed = not default and BUILD_ARG_FROMS.get(rel) == arg
            if not (pinned_default or listed):
                problems.append(f"line {number}: FROM ${{{arg}}} has no digest-pinned default")
        elif not _DIGEST.search(image):
            problems.append(f"line {number}: FROM {image} is not pinned by @sha256 digest")
        if stage:
            stages.add(stage)
    return problems


def test_the_audit_finds_every_dockerfile() -> None:
    names = {_rel(p) for p in DOCKERFILES}
    for expected in ("backend/Dockerfile", "frontend/Dockerfile", "deploy/zap-pinned/Dockerfile"):
        assert expected in names


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=_rel)
def test_every_from_is_digest_pinned(dockerfile: Path) -> None:
    problems = unpinned_froms(dockerfile.read_text(encoding="utf-8"), _rel(dockerfile))
    assert not problems, f"{_rel(dockerfile)}: {problems}"


DIGEST = "a" * 64


@pytest.mark.parametrize(
    ("text", "ok"),
    [
        (f"FROM node:22-slim@sha256:{DIGEST} AS a\nFROM a AS b\n", True),
        ("FROM node:22-slim AS a\n", False),
        ("FROM node:22-slim@sha256:abc AS a\n", False),
        (f"FROM --platform=linux/amd64 x:1@sha256:{DIGEST}\n", True),
        ("FROM scratch\n", True),
        (f"ARG B=x:1@sha256:{DIGEST}\nFROM ${{B}}\n", True),
        ("ARG B=x:1\nFROM ${B}\n", False),
        ("ARG B\nFROM ${B}\n", False),
        (f"FROM x:1@sha256:{DIGEST} AS a\nFROM b\n", False),
    ],
)
def test_the_audit_tells_pinned_from_floating(text: str, ok: bool) -> None:
    assert (unpinned_froms(text) == []) is ok


def test_a_build_arg_from_must_be_listed() -> None:
    text = "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n"
    assert unpinned_froms(text, "deploy/images/apk-upgrade/Dockerfile") == []
    assert unpinned_froms(text, "deploy/images/new/Dockerfile")


def _updates() -> list[dict]:
    path = REPO_ROOT / ".github" / "dependabot.yml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))["updates"]


def _covers(entry: dict, rel_dir: str) -> bool:
    """Whether a dependabot entry's `directory` or `directories` names `rel_dir`.

    `directories` takes globs (`/deploy/images/*`); `directory` does not."""
    wanted = "/" + rel_dir.strip("/")
    if "directory" in entry:
        return entry["directory"].rstrip("/") == wanted
    return any(fnmatch.fnmatchcase(wanted, pattern) for pattern in entry.get("directories", []))


def _entries(ecosystem: str, rel_dir: str) -> list[dict]:
    return [u for u in _updates() if u["package-ecosystem"] == ecosystem and _covers(u, rel_dir)]


@pytest.mark.parametrize("directory", ["backend", "frontend"])
def test_dependabot_refreshes_the_image_digests(directory: str) -> None:
    entries = _entries("docker", directory)
    assert len(entries) == 1, f"no docker entry for {directory}"
    entry = entries[0]
    assert entry["schedule"]["interval"] == "weekly"
    assert entry["cooldown"]["default-days"] >= 7


def _has_literal_from(text: str) -> bool:
    """Whether a Dockerfile has a FROM Dependabot can parse: a named image, not
    `scratch`, an earlier stage or a `${ARG}` (it never reads an ARG default)."""
    stages: set[str] = set()
    for _, instruction in logical_instructions(text):
        word, _, rest = instruction.partition(" ")
        if word.upper() != "FROM":
            continue
        tokens = [t for t in rest.split() if not t.startswith("--")]
        image = tokens[0]
        if len(tokens) >= 3 and tokens[1].upper() == "AS":
            stages.add(tokens[2].lower())
        if "$" not in image and image.lower() != "scratch" and image.lower() not in stages:
            return True
    return False


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=_rel)
def test_every_dockerfile_dependabot_can_read_is_in_its_config(dockerfile: Path) -> None:
    """A Dockerfile with a readable FROM and no docker entry is a pin that only
    ages (#62981). One with only `FROM ${BASE_IMAGE}` has nothing to offer."""
    if not _has_literal_from(dockerfile.read_text(encoding="utf-8")):
        pytest.skip("no FROM Dependabot can parse")
    rel_dir = _rel(dockerfile.parent)
    entries = _entries("docker", rel_dir)
    assert entries, f"{rel_dir}: no docker entry in .github/dependabot.yml"


_COMPOSE_NAME = re.compile(r"(docker-)?compose(-[\w]+)?(\.[\w-]+)?\.ya?ml", re.IGNORECASE)
#: A service image written out in full and pinned by digest: what a compose
#: entry exists to roll forward. `${REGISTRY}/...` references are not it.
_LITERAL_DIGEST_IMAGE = re.compile(r"^\s*image:\s*([^\s$]+@sha256:[0-9a-f]{64})\s*$", re.M)


def _compose_files() -> list[Path]:
    skip = {".git", "node_modules"}
    return sorted(
        p
        for p in REPO_ROOT.rglob("*")
        if p.is_file() and _COMPOSE_NAME.fullmatch(p.name) and not skip & set(p.parts)
    )


def test_the_compose_files_are_found() -> None:
    assert "deploy/concourse/docker-compose.yml" in {_rel(p) for p in _compose_files()}


@pytest.mark.parametrize("compose", _compose_files(), ids=_rel)
def test_every_compose_pin_dependabot_can_read_is_in_its_config(compose: Path) -> None:
    if not _LITERAL_DIGEST_IMAGE.search(compose.read_text(encoding="utf-8")):
        pytest.skip("no literal digest-pinned image")
    rel_dir = _rel(compose.parent)
    assert _entries("docker-compose", rel_dir), (
        f"{rel_dir}: no docker-compose entry in .github/dependabot.yml"
    )


def test_every_docker_entry_keeps_a_cooldown() -> None:
    """The cooldown is what keeps a freshly pushed tag out for a week; the docker
    and docker-compose ecosystems support `default-days` only."""
    entries = [u for u in _updates() if u["package-ecosystem"] in ("docker", "docker-compose")]
    assert len(entries) >= 5
    for entry in entries:
        assert entry["cooldown"]["default-days"] >= 7, entry
        assert not {"semver-major-days", "semver-minor-days", "semver-patch-days"} & set(
            entry["cooldown"]
        ), f"semver-*-days are not supported by {entry['package-ecosystem']}: {entry}"
