"""Which images does this repository actually run? (#427)

The containers lane scans images it **builds**: the workflow template finds
every Dockerfile and builds it, and the Concourse jobs scan the tags `publish`
pushed. That is a complete answer to "is the application image vulnerable" and
no answer at all to "is the estate vulnerable" — this estate runs fifteen
distinct images and four of them are built from source. Vault, MinIO,
Concourse, Postgres, Redis, nginx and a `registry:2` built in 2023 have never
been looked at by anything, which is visible in the lake as a negative: across
every container scan ever recorded, for any repository, not one `musl`,
`busybox`, `apk-tools`, `nginx`, `redis` or `postgres` package appears.

**The list is derived, never written down.** A hand-maintained list of fifteen
images is the next defect: it is correct on the day it is written and silently
wrong the first time somebody adds a service. The source of truth used here is
the repository's own compose files, which are what actually start the
containers — so an image joins the scan by being deployed, which is the only
event that matters, and leaves it the same way.

**Deriving from compose also answers the ownership question** #427 raises and
declines to settle. A `redis:7-alpine` finding is not naturally "TheHub's" or
"mykronos's", and filing it against a repository because a human guessed would
be worse than not filing it. The compose file that runs it is a fact rather
than a guess: the image belongs to the repository whose stack starts it, and
it lands in that repository's existing containers lane rather than in a new
capability with new grants and a new set of ways to be silently off.

**What `tag_kind` is for, and why it is not a severity.** A container finding
usually reads as "rebuild on a current base image". That is true for a *third*
of this estate and false for most of it, which was measured rather than
assumed: re-pulling every tag this estate runs removes about 13% of its
HIGH/CRITICAL findings, because the bulk sit on exact-version pins where a
pull is a no-op by definition. `tag_kind` records which case an image is in,
so the work is sortable into "refresh this" and "decide about this version" by
something other than a person reading each tag. It is derived from the tag
string alone and claims nothing more:

    digest      pinned by content    a pull cannot change anything
    pinned      two or more numbers  1.21.4, 7.14, 3.19 — a pull is a no-op
    major_line  one number           15, pg16, 7-alpine — a pull moves the base
    floating    no number            latest, alpine — a pull can change all of it

Note what this cannot see. `registry:2` classifies as `major_line`, and a pull
of it buys nothing, because upstream stopped rebuilding that tag in 2023.
Whether an upstream is still maintained is not in the tag; it is in the scan
results, which is the argument for scanning rather than for a cleverer regex.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import posixpath
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from mykronos.fingerprint import image_repository

logger = logging.getLogger(__name__)

#: Where a compose file may be called something. Both spellings of the YAML
#: extension, and both the historical `docker-compose.yml` and the name the
#: Compose Specification prefers.
COMPOSE_GLOBS: tuple[str, ...] = (
    "docker-compose*.yml",
    "docker-compose*.yaml",
    "compose*.yml",
    "compose*.yaml",
)

#: Directories never searched. The same exclusions the containers template
#: applies to Dockerfile discovery, and for the same reason: a compose file
#: inside a vendored dependency or a test fixture describes a stack this
#: repository does not run, and scanning its images reports vulnerabilities
#: nobody here can act on or fix.
PRUNED_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", ".venv", "venv", "vendor", "testdata", "__pycache__", "site-packages"}
)

Origin = Literal["built_here", "upstream", "unresolved"]
#: What an image is FOR, which is not derivable from its name or its tag.
#: `postgres:15` is a service here and a throwaway fixture in the demo stack,
#: and the reference is identical in both. So it is DECLARED, never guessed --
#: `x-mykronos-role` at the top of a compose file or on one service.
#:
#: The default is `service`, and that direction is deliberate: an undeclared
#: image counts toward risk. Guessing "tool" from a name would quietly remove
#: findings from the total, which is the one error this must not make.
Role = Literal["service", "tool"]
TagKind = Literal["digest", "pinned", "major_line", "floating"]

#: `${NAME}`, `${NAME:-default}`, `${NAME-default}`, and the bare `$NAME`.
#: Compose supports `:?` and `?` (error if unset) too; those are treated as
#: "no default", which is what they mean.
_INTERPOLATION = re.compile(
    r"""
    \$(?:
        \{ (?P<braced>[A-Za-z_][A-Za-z0-9_]*) (?P<op>:-|-|:\?|\?)? (?P<default>[^}]*) \}
      | (?P<bare>[A-Za-z_][A-Za-z0-9_]*)
    )
    """,
    re.VERBOSE,
)

_DIGIT_RUN = re.compile(r"\d+")

#: An `image:` that is *entirely* one substitution, which is the deploy-time
#: override shape. `${REGISTRY}/redis:7-alpine` is deliberately not this: a
#: configurable registry in front of an upstream image is still an upstream
#: image, and treating it as first-party would skip it silently.
_WHOLE_SUBSTITUTION = re.compile(
    r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*(?::-|-|:\?|\?)?[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)$"
)


def interpolate(raw: str, env: Mapping[str, str]) -> tuple[str, list[str]]:
    """Resolve `${VAR:-default}` the way compose does, and say what it could not.

    The unresolved names are returned rather than swallowed. A reference that
    still contains a variable is not scannable, and reporting it as an image
    called `${SOMETHING}` would produce a scan failure whose cause is three
    steps from the message.
    """
    unresolved: list[str] = []

    def substitute(match: re.Match[str]) -> str:
        name = match.group("braced") or match.group("bare")
        value = env.get(name)
        if value:
            return value
        # `:-` and `-` differ on the empty string; both fall back when the
        # variable is absent, which is the case that matters here.
        if match.group("op") in (":-", "-"):
            return match.group("default") or ""
        unresolved.append(name)
        return ""

    return _INTERPOLATION.sub(substitute, raw).strip(), unresolved


def split_reference(reference: str) -> tuple[str, str]:
    """Split an image reference into (repository, tag-or-digest).

    The tag separator is the last colon *after* the last slash, so
    `localhost:5000/mykronos-backend` is a registry on a port rather than an
    image called `localhost` at tag `5000/mykronos-backend`.
    """
    if "@" in reference:
        repository, _, digest = reference.partition("@")
        return repository, digest

    head, slash, tail = reference.rpartition("/")
    name, colon, tag = tail.partition(":")
    if not colon:
        return reference, ""
    return f"{head}{slash}{name}", tag


def classify_tag(reference: str) -> TagKind:
    """How much a `docker pull` of this reference could possibly change."""
    _, tag = split_reference(reference)

    if tag.startswith("sha256:"):
        return "digest"
    if not tag or tag == "latest":
        return "floating"

    # Counting digit runs rather than dotted components, because the tags this
    # estate runs are not all dotted: `RELEASE.2025-04-22T22-12-26Z` and
    # `7.14` are both fully-specified versions, and `7-alpine` and `pg16` are
    # both a major line with a variant bolted on.
    runs = len(_DIGIT_RUN.findall(tag))
    if runs == 0:
        return "floating"
    if runs == 1:
        return "major_line"
    return "pinned"


@dataclass(frozen=True)
class ComposeService:
    """One `image:` line, and what this module concluded about it."""

    compose_path: str
    service: str
    raw_image: str
    reference: str
    origin: Origin
    #: Why `origin` is what it is, in a form that can be printed beside the
    #: image. A classification nobody can audit is a classification nobody
    #: should act on.
    reason: str
    unresolved_vars: tuple[str, ...] = ()
    #: `service` unless a compose file says otherwise. See `Role`.
    role: Role = "service"
    #: Where that role came from, in the same form `reason` takes -- so a
    #: reader can tell "declared a tool" from "nobody said, so it counts".
    role_reason: str = "not declared; counted as a service"
    #: For a service with `build:`, the build context and Dockerfile relative
    #: to the derivation root (POSIX). `None` when there is no build, or when
    #: the context is outside the tree and so not this repository's to build.
    build_context: str | None = None
    build_dockerfile: str | None = None

    @property
    def tag_kind(self) -> TagKind:
        return classify_tag(self.reference)


@dataclass(frozen=True)
class BuiltImage:
    """An image a compose file builds here rather than pulls.

    The containers lane cannot scan these by reference -- the tag compose
    gives them exists only on the machine that ran the build -- so it builds
    the same context and scans the result (`--builds-output`). This is how the
    demo's ZAP, built from `deploy/zap/Dockerfile`, stays in scope after it
    stopped being an upstream `image:`.
    """

    #: The repository part of the service's `image:`, which the lane reuses as
    #: the name it pushes under, so a finding keeps one identity across builds.
    name: str
    context: str
    dockerfile: str
    role: Role
    run_by: tuple[str, ...]


@dataclass
class Derivation:
    """Every `image:` in a tree, sorted into what this lane should scan."""

    services: list[ComposeService] = field(default_factory=list)
    compose_files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def of_origin(self, origin: Origin) -> list[ComposeService]:
        return [service for service in self.services if service.origin == origin]

    def images(self) -> list[str]:
        """The upstream references to scan: deduplicated and ordered.

        Deduplicated because four of TheHub's containers run the same
        `pgvector/pgvector:pg16`, and scanning it four times would produce
        four copies of one finding under one path — the identity collapse
        spec 05 §5 warns about, arrived at from the other direction.
        """
        return sorted({service.reference for service in self.of_origin("upstream")})

    def builds(self) -> list[BuiltImage]:
        """What the lane must build to scan: one entry per image name.

        Only a service with a literal `image:` qualifies. Without one compose
        invents a name from the project, and a deploy-time override is a
        publish pipeline's artefact, scanned where it is published.
        """
        by_name: dict[str, list[ComposeService]] = {}
        for service in self.of_origin("built_here"):
            if service.build_context is None or service.build_dockerfile is None:
                continue
            if "$" in service.raw_image or not service.reference:
                continue
            name = split_reference(service.reference)[0]
            by_name.setdefault(name, []).append(service)
        built = []
        for name, services in sorted(by_name.items()):
            first = services[0]
            built.append(
                BuiltImage(
                    name=name,
                    context=first.build_context or "",
                    dockerfile=first.build_dockerfile or "",
                    # The stricter answer wins, as for `images()`.
                    role="service" if any(s.role == "service" for s in services) else "tool",
                    run_by=tuple(sorted(f"{s.compose_path}::{s.service}" for s in services)),
                )
            )
        return built

    def as_dict(self) -> dict[str, Any]:
        return {
            "compose_files": self.compose_files,
            "images": [
                {
                    "reference": reference,
                    "tag_kind": classify_tag(reference),
                    # An image is a `tool` only where a compose file said so.
                    # Where two services disagree about one reference, the
                    # stricter answer wins: anything running it as a service
                    # makes it a service. Losing a finding to a disagreement
                    # is the error worth avoiding.
                    "role": (
                        "service"
                        if any(
                            svc.role == "service"
                            for svc in self.of_origin("upstream")
                            if svc.reference == reference
                        )
                        else "tool"
                    ),
                    "run_by": sorted(
                        f"{service.compose_path}::{service.service}"
                        for service in self.of_origin("upstream")
                        if service.reference == reference
                    ),
                }
                for reference in self.images()
            ],
            "built_here": sorted(
                f"{service.compose_path}::{service.service}"
                for service in self.of_origin("built_here")
            ),
            "builds": [
                {
                    "name": build.name,
                    "context": build.context,
                    "dockerfile": build.dockerfile,
                    "role": build.role,
                    "run_by": list(build.run_by),
                }
                for build in self.builds()
            ],
            "unresolved": sorted(
                f"{service.compose_path}::{service.service} ({service.raw_image})"
                for service in self.of_origin("unresolved")
            ),
            "warnings": self.warnings,
        }


_ROLE_KEY = "x-mykronos-role"


def _declared_role(
    document: Mapping[str, Any],
    where: str,
    *,
    default_reason: str | None,
    inherited: Role = "service",
) -> tuple[Role, str]:
    """Read `x-mykronos-role`, or fall back without inventing anything.

    `x-` is compose's own extension prefix, so this is a valid compose
    document and `docker compose` ignores the key entirely.

    An unrecognised value is NOT an error and NOT a tool. It falls back to
    whatever was inherited and says so, because the alternative -- failing the
    derivation on a typo -- takes the whole estate's image list out with it,
    and the alternative to THAT -- treating an unknown string as `tool` --
    removes findings from the total on the strength of a misspelling.
    """
    raw = document.get(_ROLE_KEY)
    if raw is None:
        return inherited, default_reason or "not declared; counted as a service"
    value = str(raw).strip().lower()
    if value in ("service", "tool"):
        return value, f"{where} {_ROLE_KEY}: {value}"  # type: ignore[return-value]
    return (
        inherited,
        f"{where} {_ROLE_KEY}: {raw!r}, which is not a role; counted as {inherited}",
    )


def _origin_of(
    definition: Mapping[str, Any], raw_image: str, unresolved: Sequence[str]
) -> tuple[Origin, str]:
    """Is this image built by the repository that declares it?

    Two signals, and both are facts in the file rather than a name-shaped
    guess. Structure cannot tell `postgres:15` from `mykronos-backend:latest`
    — an unqualified single-segment name with a tag, both of them — so this
    does not try.

    A `build:` key is the unambiguous case. The other is the deploy-time
    override, `${MYKRONOS_IMAGE_BACKEND:-mykronos-backend:latest}`: a service
    whose image a publish pipeline substitutes is that pipeline's own
    artefact, already scanned by tag before it was ever promoted. An upstream
    image is written literally, because there is nothing to substitute.
    """
    if definition.get("build") is not None:
        return "built_here", "the service declares `build:`"
    if unresolved:
        return "unresolved", f"unset variable(s): {', '.join(sorted(set(unresolved)))}"
    if _WHOLE_SUBSTITUTION.match(raw_image):
        return (
            "built_here",
            "the image is a deploy-time override, so a publish pipeline supplies the tag",
        )
    return "upstream", "a literal reference to an image this repository does not build"


def services_from_compose(
    text: str, compose_path: str, env: Mapping[str, str] | None = None
) -> tuple[list[ComposeService], list[str]]:
    """Read one compose file. Returns (services, warnings)."""
    env = env if env is not None else {}
    warnings: list[str] = []

    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as error:
        # Not raised. One unparseable compose file must not cost the estate
        # its whole scan, and a lane that goes red on a YAML error in a file
        # it merely reads is a lane people switch off.
        return [], [f"{compose_path}: could not be parsed as YAML ({error})"]

    if not isinstance(document, dict):
        return [], [f"{compose_path}: is not a compose document"]

    raw_services = document.get("services")
    if not isinstance(raw_services, dict):
        return [], []

    file_role, file_role_reason = _declared_role(
        document, f"{compose_path} declares", default_reason=None
    )

    found: list[ComposeService] = []
    for name, definition in raw_services.items():
        if not isinstance(definition, dict):
            continue
        raw_image = definition.get("image")
        if not isinstance(raw_image, str) or not raw_image.strip():
            if definition.get("build") is None:
                warnings.append(f"{compose_path}::{name}: no `image:` and no `build:`")
            continue

        reference, unresolved = interpolate(raw_image.strip(), env)
        origin, reason = _origin_of(definition, raw_image, unresolved)
        role, role_reason = _declared_role(
            definition,
            f"{compose_path}::{name} declares",
            default_reason=file_role_reason,
            inherited=file_role,
        )
        if origin == "upstream" and not reference:
            origin, reason = "unresolved", "the image resolved to an empty reference"

        build_context, build_dockerfile, build_warning = _build_paths(
            definition.get("build"), compose_path
        )
        if build_warning:
            warnings.append(f"{compose_path}::{name}: {build_warning}")

        found.append(
            ComposeService(
                compose_path=compose_path,
                service=str(name),
                role=role,
                role_reason=role_reason,
                raw_image=raw_image.strip(),
                reference=reference,
                origin=origin,
                reason=reason,
                unresolved_vars=tuple(unresolved),
                build_context=build_context,
                build_dockerfile=build_dockerfile,
            )
        )

    return found, warnings


def _build_paths(build: object, compose_path: str) -> tuple[str | None, str | None, str | None]:
    """A `build:` section as (context, dockerfile, warning), relative to the root.

    Both compose spellings: a bare context string, or a mapping with `context`
    and `dockerfile`. Paths are relative to the compose file. A context that
    leaves the tree, is absolute, is a URL or is interpolated is not built:
    the lane builds this checkout and nothing else, and saying so beats a
    kaniko error three steps away.
    """
    if build is None:
        return None, None, None
    if isinstance(build, str):
        context, dockerfile = build, "Dockerfile"
    elif isinstance(build, dict):
        if "dockerfile_inline" in build:
            return None, None, "an inline Dockerfile is not built by the containers lane"
        context = str(build.get("context") or ".")
        dockerfile = str(build.get("dockerfile") or "Dockerfile")
    else:
        return None, None, "`build:` is neither a path nor a mapping"

    if "$" in context or "$" in dockerfile or "://" in context or context.startswith("git@"):
        return None, None, f"build context {context!r} is not a path in this tree"
    if posixpath.isabs(context) or posixpath.isabs(dockerfile):
        return None, None, f"build context {context!r} is outside the repository"
    base = posixpath.dirname(compose_path)
    resolved = posixpath.normpath(posixpath.join(base, context))
    if resolved == ".." or resolved.startswith("../"):
        return None, None, f"build context {context!r} is outside the repository"
    resolved_dockerfile = posixpath.normpath(posixpath.join(resolved, dockerfile))
    if resolved_dockerfile == ".." or resolved_dockerfile.startswith("../"):
        return None, None, f"Dockerfile {dockerfile!r} is outside the repository"
    if any(character.isspace() for character in resolved_dockerfile):
        # `--builds-output` is a space-separated line a shell `read` splits.
        return None, None, f"build path {resolved_dockerfile!r} contains whitespace; not built"
    return resolved, resolved_dockerfile, None


def discover_compose_files(root: Path) -> list[Path]:
    """Every compose file under `root`, excluding vendored and fixture trees."""
    found: set[Path] = set()
    for directory, subdirectories, _ in os.walk(root):
        subdirectories[:] = [name for name in subdirectories if name not in PRUNED_DIRS]
        here = Path(directory)
        for pattern in COMPOSE_GLOBS:
            found.update(path for path in here.glob(pattern) if path.is_file())
    return sorted(found)


def derive(root: Path, env: Mapping[str, str] | None = None) -> Derivation:
    """Every image this repository's compose files run."""
    derivation = Derivation()

    for path in discover_compose_files(root):
        relative = path.relative_to(root).as_posix()
        derivation.compose_files.append(relative)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            derivation.warnings.append(f"{relative}: could not be read ({error})")
            continue
        services, warnings = services_from_compose(text, relative, env)
        derivation.services.extend(services)
        derivation.warnings.extend(warnings)

    if not derivation.compose_files:
        # Not an error, and said out loud. A repository with no compose file
        # runs no stack here, and "scanned, nothing to scan" has to stay
        # distinguishable from "nothing looked" — the same distinction the
        # containers template draws for a repository with no Dockerfile.
        derivation.warnings.append("no compose file found; this repository declares no stack")

    return derivation


def summarise(derivation: Derivation) -> str:
    """The human-readable half, for a build log."""
    lines = [
        f"Compose files read: {len(derivation.compose_files)}"
        + (f" ({', '.join(derivation.compose_files)})" if derivation.compose_files else ""),
        f"Images to scan: {len(derivation.images())}",
    ]
    by_reference = {
        service.reference: service
        for service in sorted(derivation.of_origin("upstream"), key=lambda s: s.reference)
    }
    for reference, service in sorted(by_reference.items()):
        lines.append(f"  {reference}  [{service.tag_kind}, {service.role}]")
    builds = derivation.builds()
    lines.append(f"Images to build and scan: {len(builds)}")
    for build in builds:
        lines.append(f"  {build.name}  <- {build.dockerfile}  [{build.role}]")
    built = {run_by for build in builds for run_by in build.run_by}
    for service in derivation.of_origin("built_here"):
        if f"{service.compose_path}::{service.service}" in built:
            continue
        lines.append(
            f"  (skipped) {service.compose_path}::{service.service} "
            f"-> {service.raw_image}: {service.reason}"
        )
    for service in derivation.of_origin("unresolved"):
        lines.append(
            f"  (unresolved) {service.compose_path}::{service.service} "
            f"-> {service.raw_image}: {service.reason}"
        )
    lines.extend(f"  (warning) {warning}" for warning in derivation.warnings)
    return "\n".join(lines)


def _environment(pairs: Iterable[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    for pair in pairs:
        name, _, value = pair.partition("=")
        env[name] = value
    return env


def _repository_name(reference: str) -> str:
    """`192.0.2.1:5000/mykronos-zap:abc` and `mykronos-zap:local` -> `mykronos-zap`."""
    repository = image_repository(reference)
    return repository.removeprefix("library/")


def annotate_reports(derivation: Derivation, directory: Path) -> dict[str, int]:
    """Stamp each Trivy report with the role its image was declared to have (#666).

    The containers lane scans every image the compose files run, and until this
    the role a compose file declared - `x-mykronos-role: tool` - stopped at the
    build log: the findings, and so the risk score, never heard it. This writes
    `properties.mykronosRole` into each run whose `imageName` is a declared
    tool, which the Trivy adapter carries onto every finding.

    Only `tool` is written. A service needs no mark - it is the default, and
    the default is the direction that cannot lose a finding.

    Every report is matched by repository name, with the registry, tag and
    digest dropped. An image the lane built (`builds()`) is reported under the
    name it was pushed as, `<registry>/<name>:<sha>`, which no compose file
    says. A pulled image is reported under whatever registry the lane resolved
    `${REGISTRY}` to, which need not be what this derivation resolved it to:
    the lane sets the LAN address to derive the scan list, and this step runs
    without it, so `ci-tools` read `localhost:5000/...` here and
    `192.168.65.254:5000/...` in its report, and its 84 findings were scored
    (TheHub #62655).

    The stricter answer wins, as in `builds()` and `as_dict()`: a repository
    that any compose service not declared a tool runs is never marked, so the
    looser match cannot cost a finding. That is every service, whatever its
    origin - pulled, built, a deploy-time override such as
    `${MYKRONOS_IMAGE_BACKEND:-mykronos-backend:latest}`, a `build:` with an
    interpolated `image:`, or unresolved - and its repository as this
    derivation resolved it, under any registry or tag. Only the tools are
    limited to what the lane scans by reference or builds. What it cannot
    cover is a service whose `image:` resolves to no repository at all
    (`${IMAGE}` unset): nothing names it, so nothing can be subtracted.
    """
    images = derivation.as_dict()["images"]
    builds = derivation.builds()
    # Every non-tool service, not only the ones `images` and `builds` list (a
    # superset of both): a deploy-time override, an interpolated `build:`
    # image and an unresolved image are in neither, and a tool naming one of
    # their repositories must not mark its reports (TheHub #62655 review B1).
    services = {
        _repository_name(service.reference)
        for service in derivation.services
        if service.role != "tool" and service.reference
    }
    tools = (
        {
            _repository_name(str(image["reference"]))
            for image in images
            if image.get("role") == "tool"
        }
        | {_repository_name(build.name) for build in builds if build.role == "tool"}
    ) - services
    counts = {"reports": 0, "tool_reports": 0}
    for path in sorted(directory.glob("*.sarif")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        counts["reports"] += 1
        changed = False
        for run in document.get("runs") or []:
            if not isinstance(run, dict):
                continue
            properties = run.get("properties")
            if not isinstance(properties, dict):
                continue
            image_name = str(properties.get("imageName") or "").strip()
            if image_name and _repository_name(image_name) in tools:
                properties["mykronosRole"] = "tool"
                changed = True
        if changed:
            path.write_text(json.dumps(document), encoding="utf-8")
            counts["tool_reports"] += 1
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m mykronos.estate_images",
        description=(
            "List the images this repository's compose files run, so the "
            "containers lane can scan what is deployed rather than only what "
            "it builds (#427)."
        ),
    )
    parser.add_argument("--root", default=".", help="Repository root to search (default: .)")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="`text` is one image reference per line, for a shell loop. `json` carries "
        "the provenance, the tag kind and everything that was skipped.",
    )
    parser.add_argument(
        "--output", default="-", help="Write to this file instead of stdout ('-' for stdout)"
    )
    parser.add_argument(
        "--set",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="A compose variable, repeatable. The process environment is used as well.",
    )
    parser.add_argument(
        "--builds-output",
        metavar="FILE",
        help="Also write the images compose builds here, one `name context dockerfile` "
        "line each (paths relative to --root), for the lane to build and scan. "
        "Written even when empty, so a missing file means this step did not run.",
    )
    parser.add_argument(
        "--annotate",
        metavar="DIR",
        help="Also mark every Trivy report in DIR whose image a compose file declares "
        "a tool (#666), so its findings are listed but not scored.",
    )
    parser.add_argument(
        "--use-process-env",
        action="store_true",
        help="Also resolve compose variables from this process's environment. Off by "
        "default so the same tree derives the same list wherever it runs.",
    )
    arguments = parser.parse_args(argv)

    root = Path(arguments.root).resolve()
    if not root.is_dir():
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 2

    env: dict[str, str] = dict(os.environ) if arguments.use_process_env else {}
    env.update(_environment(arguments.set))

    derivation = derive(root, env)

    # The summary goes to stderr so `--output -` stays pipeable while the
    # build log still shows what was decided and why.
    print(summarise(derivation), file=sys.stderr)

    if arguments.format == "json":
        payload = json.dumps(derivation.as_dict(), indent=2) + "\n"
    else:
        payload = "".join(f"{reference}\n" for reference in derivation.images())

    if arguments.output == "-":
        sys.stdout.write(payload)
    else:
        Path(arguments.output).write_text(payload, encoding="utf-8")

    if arguments.builds_output:
        Path(arguments.builds_output).write_text(
            "".join(
                f"{build.name} {build.context} {build.dockerfile}\n"
                for build in derivation.builds()
            ),
            encoding="utf-8",
        )

    if arguments.annotate:
        counts = annotate_reports(derivation, Path(arguments.annotate))
        print(
            f"Marked {counts['tool_reports']} of {counts['reports']} report(s) as "
            "tool images (#666).",
            file=sys.stderr,
        )

    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
