"""Agent-credential purposes as an allow-list, each with its route scope (D-187, TheHub #63020).

`agent-purpose-policy-v1.yaml` (repo root, a governance-class file) names
every purpose an agent credential may carry: its role, the route groups it
may read and write, whether it may pass the perimeter gate alone, who may
mint it and which purposes it may mint (D-187 §1.2). This module loads and
validates it (§1.3). Any error raises `PurposePolicyError`, and the lifespan
lets that stop startup: an agent's authority is never read from a file that
does not parse.

PR a of 63020 changes no behaviour. Mint (§1.4), the deploy-time check
(§1.5) and request time (63018) come later; the pure row helpers
`minter_kind`, `is_off_list` and `near_miss` are here so that they have one
definition when they do.
"""
from __future__ import annotations

import logging
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

logger = logging.getLogger(__name__)

VERSION = "agent-purposes-v1.0"
#: §1.3 rule 2: a full match. `\Z`, never `$`, which admits a trailing newline.
_NAME = re.compile(r"\A[a-z][a-z0-9-]{1,31}\Z")
_ROUTE = re.compile(r"\A(GET|POST|PUT|PATCH|DELETE) (/\S*)\Z")
_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
#: Skeletons this long or longer collide at one edit, and are contained (§1.3 rule 3).
_LONG = 6

Role = Literal["agent", "viewer"]
MinterKind = Literal["human", "agent", "platform"]


class PurposePolicyError(ValueError):
    """The purpose policy is missing, malformed or breaks a §1.3 rule."""


# -- parsing (rule 1: a known version, known keys, every field present) -------------
class _PurposeIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    role: Role
    reads: Literal["all"] | list[str]
    writes: list[str]
    alone_at_gate: bool
    minted_by: list[MinterKind]
    may_mint: list[str]
    owner: str


class _PolicyIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: str
    route_groups: dict[str, list[str]]
    purposes: dict[str, _PurposeIn]


@dataclass(frozen=True)
class Purpose:
    name: str
    role: Role
    #: "all", or the route groups it may read.
    reads: str | tuple[str, ...]
    writes: tuple[str, ...]
    alone_at_gate: bool
    minted_by: frozenset[str]
    may_mint: tuple[str, ...]
    owner: str


@dataclass(frozen=True)
class PurposePolicy:
    version: str
    route_groups: Mapping[str, tuple[str, ...]]
    purposes: Mapping[str, Purpose]


# -- §1.3 rule 3: what a name reads as ---------------------------------------------
#: Letters that print as Latin ones after casefolding (as agents.purpose_key's).
_LOOKALIKE_LETTERS = {
    "ѵ": "v", "ν": "v", "ʋ": "v", "е": "e", "ҽ": "e", "℮": "e", "г": "r", "ᴦ": "r",
    "і": "i", "ı": "i", "ι": "i", "ɩ": "i", "ӏ": "i", "ƒ": "f", "ꞙ": "f",
}
#: Digits and symbols that stand for letters, and `l` read as `i` (§1.3 rule 3).
_STAND_INS = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
              "|": "i", "!": "i", "$": "s", "@": "a", "l": "i"}
_FOLD = str.maketrans({**_LOOKALIKE_LETTERS, **_STAND_INS})
#: Read only AFTER non-letters are dropped, so `verip-hier` meets its `ph`.
_DIGRAPHS = (("ph", "f"), ("rn", "m"), ("vv", "w"))


def skeleton(name: object) -> str:
    """What a purpose reads as, in D-187 §1.3's order: NFKD and casefold; the
    lookalike letters, the digit and symbol stand-ins and `l` mapped; then
    everything that is not a-z dropped; and only then `ph`, `rn` and `vv`."""
    folded = unicodedata.normalize("NFKD", str(name or "")).casefold().translate(_FOLD)
    letters = "".join(c for c in folded if "a" <= c <= "z")
    for pair, single in _DIGRAPHS:
        letters = letters.replace(pair, single)
    return letters


def _one_edit(a: str, b: str) -> bool:
    """Damerau-Levenshtein distance of at most one (an adjacent swap is one)."""
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
        return len(diff) == 1 or (
            len(diff) == 2 and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def _close(a: str, b: str) -> bool:
    """Equal skeletons, or one edit apart when both are six letters or more."""
    return a == b or (len(a) >= _LONG and len(b) >= _LONG and _one_edit(a, b))


def collision(a: str, a_role: str, b: str, b_role: str) -> bool:
    """Whether two names in the file are confusable (§1.3 rule 3): equal
    skeletons; one edit apart when both are six letters or more; or an
    `agent` purpose's skeleton containing a `viewer` one of six or more."""
    sa, sb = skeleton(a), skeleton(b)
    if _close(sa, sb):
        return True
    for writer, w_role, viewer, v_role in ((sa, a_role, sb, b_role), (sb, b_role, sa, a_role)):
        if w_role == "agent" and v_role == "viewer" and len(viewer) >= _LONG and viewer in writer:
            return True
    return False


def valid_name(name: str) -> bool:
    return bool(_NAME.match(name))


# -- loading ----------------------------------------------------------------------
def _parse(document: Any) -> PurposePolicy:
    try:
        raw = _PolicyIn.model_validate(document)
    except ValidationError as exc:
        raise PurposePolicyError(f"agent purpose policy does not parse: {exc}") from exc
    if raw.version != VERSION:
        raise PurposePolicyError(f"agent purpose policy version {raw.version!r} is not {VERSION!r}")
    purposes = {
        name: Purpose(
            name=name, role=p.role,
            reads=p.reads if isinstance(p.reads, str) else tuple(p.reads),
            writes=tuple(p.writes), alone_at_gate=p.alone_at_gate,
            minted_by=frozenset(p.minted_by), may_mint=tuple(p.may_mint), owner=p.owner)
        for name, p in raw.purposes.items()
    }
    policy = PurposePolicy(
        version=raw.version,
        route_groups=MappingProxyType({g: tuple(r) for g, r in raw.route_groups.items()}),
        purposes=MappingProxyType(purposes),
    )
    _check(policy)
    return policy


def _reads(p: Purpose) -> tuple[str, ...]:
    return () if p.reads == "all" else tuple(p.reads)


def _check(policy: PurposePolicy) -> None:
    """§1.3 rules 2, 3, 5 and 6, and rule 4's shape (served routes: check_routes)."""
    names = list(policy.purposes)
    for name in names:  # rule 2
        if not valid_name(name):
            raise PurposePolicyError(
                f"purpose name {ascii(name)} is not a full match of [a-z][a-z0-9-]{{1,31}}")
    for i, a in enumerate(names):  # rule 3
        for b in names[i + 1:]:
            pa, pb = policy.purposes[a], policy.purposes[b]
            if collision(a, pa.role, b, pb.role):
                raise PurposePolicyError(
                    f"purpose {a!r} collides with {b!r} (they read as "
                    f"{skeleton(a)!r} and {skeleton(b)!r})")
    written: set[str] = set()
    read: set[str] = set()
    for p in policy.purposes.values():
        for group in (*_reads(p), *p.writes):
            if group not in policy.route_groups:
                raise PurposePolicyError(f"purpose {p.name!r} names no route group {group!r}")
        written.update(p.writes)
        read.update(_reads(p))
        if p.role == "viewer" and p.writes:  # rule 5
            raise PurposePolicyError(f"purpose {p.name!r} is a viewer with writes {list(p.writes)}")
        if "platform" in p.minted_by and p.minted_by != {"platform"}:
            raise PurposePolicyError(
                f"purpose {p.name!r}: a platform-minted purpose has no other minter")
    for group, routes in policy.route_groups.items():  # rule 4's shape
        for route in routes:
            m = _ROUTE.match(route)
            if not m:
                raise PurposePolicyError(f"route group {group!r}: {route!r} is not 'METHOD /path'")
            if group in written and m.group(1) not in _MUTATING:
                raise PurposePolicyError(f"route group {group!r} is in writes but holds {route!r}")
            if group in read and m.group(1) != "GET":
                raise PurposePolicyError(f"route group {group!r} is in reads but holds {route!r}")
    for p in policy.purposes.values():  # rule 6: minting cannot escalate
        for child_name in p.may_mint:
            child = policy.purposes.get(child_name)
            if child is None:
                raise PurposePolicyError(
                    f"purpose {p.name!r} may_mint {child_name!r}, which is not listed")
            wider_reads = p.reads != "all" and (
                child.reads == "all" or not set(_reads(child)) <= set(_reads(p)))
            if not set(child.writes) <= set(p.writes) or wider_reads:
                raise PurposePolicyError(
                    f"purpose {p.name!r} may_mint {child_name!r}, whose reads or writes are wider")
            if "agent" not in child.minted_by:
                raise PurposePolicyError(
                    f"purpose {p.name!r} may_mint {child_name!r}, whose minted_by lacks agent")


def check_routes(policy: PurposePolicy, served: Iterable[str]) -> PurposePolicy:
    """§1.3 rule 4: every route-group entry is a route the app serves."""
    known = frozenset(served)
    for group, routes in policy.route_groups.items():
        for route in routes:
            if route not in known:
                raise PurposePolicyError(f"route group {group!r}: {route!r} is not served")
    return policy


def load_purpose_policy(path: Path, served: Iterable[str] | None = None) -> PurposePolicy:
    """Load and validate the file; with `served`, check its routes too."""
    try:
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise PurposePolicyError(f"agent purpose policy at {path} cannot be read: {exc}") from exc
    policy = _parse(document)
    if served is not None:
        check_routes(policy, served)
    logger.info("Loaded agent purpose policy %s from %s (%d purposes)",
                policy.version, path, len(policy.purposes))
    return policy


@lru_cache(maxsize=4)
def cached_purpose_policy(path: Path) -> PurposePolicy:
    return load_purpose_policy(path)


# -- the route table ------------------------------------------------------------------
def _routes(app: Any) -> list[Any]:
    import fastapi.routing

    walk = getattr(fastapi.routing, "iter_route_contexts", None)
    return list(walk(app.routes)) if walk is not None else list(app.routes)


def served_routes(app: Any) -> frozenset[str]:
    """Every "METHOD /path" the app serves (HEAD, which Starlette adds, left out)."""
    return frozenset(
        f"{method} {route.path}"
        for route in _routes(app) if getattr(route, "path", None)
        for method in (getattr(route, "methods", None) or ()) if method != "HEAD"
    )


def person_only_routes(app: Any) -> frozenset[str]:
    """Routes only a person may call: a `HumanDep` dependency, or a handler that
    calls `require_admin` (§1.3 rule 7, which a test holds the file to)."""
    import inspect

    from mykronos.adminauth import require_human

    def needs_human(dependant: Any) -> bool:
        return any(getattr(d, "call", None) is require_human or needs_human(d)
                   for d in getattr(dependant, "dependencies", ()))

    out: set[str] = set()
    for route in _routes(app):
        endpoint = getattr(route, "endpoint", None)
        try:
            calls_admin = endpoint is not None and "require_admin(" in inspect.getsource(endpoint)
        except (OSError, TypeError):
            calls_admin = False
        if needs_human(getattr(route, "dependant", None)) or calls_admin:
            out.update(f"{m} {route.path}" for m in (getattr(route, "methods", None) or ())
                       if m != "HEAD")
    return frozenset(out)


# -- a credential row (pure; mint, the deploy check and request time use these) -----
def minter_kind(row: Any) -> MinterKind:
    """As the gate reads a row: `platform` when platform_started, `agent` when it
    has a lineage, `human` otherwise (§1.2)."""
    def get(key: str) -> Any:
        return row.get(key) if isinstance(row, Mapping) else getattr(row, key, None)

    if get("platform_started"):
        return "platform"
    if get("lineage"):
        return "agent"
    return "human"


def is_off_list(purpose: str, minter: str, policy: PurposePolicy) -> bool:
    """Not exactly a listed name (byte for byte), or minted by a kind outside its
    purpose's `minted_by` (§1.2, §1.5)."""
    listed = policy.purposes.get(purpose)
    return listed is None or minter not in listed.minted_by


def near_miss(purpose: str, policy: PurposePolicy) -> bool:
    """A live row's purpose that is not listed but reads as, or one edit from, a
    listed `viewer` purpose. Containment does not apply to a live row (§1.3)."""
    if purpose in policy.purposes:
        return False
    s = skeleton(purpose)
    return any(_close(s, skeleton(v.name)) for v in policy.purposes.values() if v.role == "viewer")
