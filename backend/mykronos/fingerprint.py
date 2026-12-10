"""Deterministic finding identity.

Implements specs/05-datalake.md §5. This module is the *only* place a
`finding_id` is ever produced — clients never supply one, so the rule has
exactly one implementation and stays auditable.

The property this module exists to guarantee: a finding survives unrelated
edits above it. Inserting an import at the top of a file must not retire the
finding and re-report it as new, because doing so destroys `first_seen_at`
and every metric derived from it.
"""

from __future__ import annotations

import hashlib
import re

FINGERPRINT_V2_SNIPPET = "v2-snippet"
"""Identity anchored to the code itself, with a positional symbol.

Superseded for the adapters that infer a symbol by `FINGERPRINT_V3_SNIPPET`.
Still what a code finding gets when the adapter did not declare the newer
rule: one that never infers a symbol (ZAP, gitleaks, checkov), or a runner
still pinned to an older uploader.
"""

FINGERPRINT_V3_SNIPPET = "v3-snippet"
"""Identity anchored to the code, with the symbol that *encloses* it (D-139).

Same hash as `v2-snippet` over different inputs: the adapter's symbol is
bounded by indentation or braces and never read from a string literal, and a
snippet sliced from disk is the matched lines alone (B-067). Keeping the hash
means a finding whose inputs did not change keeps its id; only the findings
the old rule identified wrongly are re-keyed. The adapter declares the rule
in the raw record (`IDENTITY_KEY`) because the uploader runs at whatever ref
a pipeline pins, so the API cannot assume which rule produced a submission.
"""

#: Where an adapter records which identity rule produced a finding, and the
#: `v2-snippet` inputs that differ from the submitted ones (D-139).
IDENTITY_KEY = "mykronos_identity"

FINGERPRINT_V3_ROUTE_ENV = "v3-route-env"
"""A DAST route, in the environment that served it (D-155, TheHub #60723).

The same `code` digest as `v2-snippet`, with the environment as the symbol:
the route is the location and the environment is what encloses it. Under
`v2-snippet` a ZAP finding had no symbol, so demo, staging and production
reporting one route were one row, and each lane's runs re-described or closed
the others'. The `v2-snippet` id is recoverable from the same inputs with the
symbol taken away, which is what `v2_predecessor_id` computes.
"""

#: The DAST lanes that each scan one environment, by the tool name they upload
#: under, and the environment each one is (D-155). A tool absent from here --
#: `zap` itself, which `mykronos.yml` still uploads under -- keeps the
#: `v2-snippet` identity it always had.
DAST_ENVIRONMENT_TOOLS: dict[str, str] = {
    "zap-demo": "demo",
    "zap-prod": "prod",
    "zap-staging": "staging",
}

#: A lane whose findings moved to other lanes by a change of tool name, and
#: the lanes they moved to (D-155). Absence reconciliation and carry-forward
#: partition on the tool, so the old lane never scans again; this is what lets
#: `carry_forward` withdraw a finding stranded in it once every lane that could
#: claim it has scanned.
LANE_SUCCESSORS: dict[str, tuple[str, ...]] = {
    "zap": tuple(sorted(DAST_ENVIRONMENT_TOOLS)),
}

#: Identity rules whose adapter records the `v2-snippet` inputs it changed.
_REKEYED_RULES = (FINGERPRINT_V3_SNIPPET, FINGERPRINT_V3_ROUTE_ENV)

FINGERPRINT_V1_LINE = "v1-line"
"""Degraded fallback when an adapter supplies no snippet or symbol.

Rows carrying this version are churn-prone by construction. They are counted
as a data-quality metric rather than being silently accepted as equivalent.
"""

FINGERPRINT_DEPENDENCY = "v2-package"
"""Dependency findings key on the package, not a source location."""

FINGERPRINT_CONTAINER = "v3-package-image"
"""A package inside a named container image.

`v2-package` alone keyed a container finding on (CVE, package) and nothing
else, so one Go `stdlib` CVE present in twenty images was one row labelled
with whichever image was written last. Measured on 2026-09-24: 6,673 Trivy
results became 4,875 findings, and an acceptance recorded against one image
silently covered the same package in every other image. The image is the
asset a container finding is about, so it is part of the key.
"""

FINGERPRINT_REPO_LEVEL = "v2-repo"

#: Spec 14 §5. Keyed on address and port rather than hostname, which is often
#: absent, and deliberately not on the service banner, which changes on every
#: patch and would churn identity on exactly the events that should instead
#: resolve the finding.
#:
#: Known weakness, recorded in spec 14: on DHCP a host that changes address
#: becomes a new finding.
FINGERPRINT_NETWORK = "v1-network"
"""Findings with neither a file nor a package (e.g. cloud posture checks)."""

# Field separator: a unit-separator byte cannot appear in any of the inputs we
# hash, so field boundaries are unambiguous and two different tuples can never
# serialise to the same string.
_SEP = "\x1f"
_NULL = "\x00<none>"

_WHITESPACE_RUN = re.compile(r"\s+")


def normalize_snippet(snippet: str) -> str:
    """Reduce a code snippet to a form stable under reformatting.

    Strips leading/trailing whitespace per line, collapses internal whitespace
    runs to a single space, and drops blank lines.

    Deliberately *not* language-aware — no comment stripping, no parsing, no
    case folding. Being dumb here is the point: a finding should survive
    reindentation and code motion, but must be correctly retired when the
    vulnerable code itself changes. Anything cleverer starts making judgement
    calls about which source changes are semantically meaningful, which is not
    a decision the dedup layer is entitled to make.
    """
    lines = (_WHITESPACE_RUN.sub(" ", line).strip() for line in snippet.splitlines())
    return "\n".join(line for line in lines if line)


def image_repository(reference: str) -> str:
    """The part of an image reference that names the same image across builds.

    Tag and digest are dropped: the application images are tagged with a
    commit SHA, so keeping the tag would re-key every container finding on
    every commit, and an upgrade either removes a CVE (the finding resolves by
    absence) or does not (it is the same finding) — the rule `v2-package`
    already applies by excluding the package version.

    A registry host is dropped as well, for the same reason: the build pushes
    to this host's LAN address, which is not a property of the image. A
    single-component Docker Hub name gains `library/`, so `postgres:15` and
    Trivy's own `library/postgres` agree.
    """
    ref = reference.strip().split("@", 1)[0]
    if ref.rfind(":") > ref.rfind("/"):
        ref = ref[: ref.rfind(":")]
    parts = [part for part in ref.split("/") if part]
    had_host = len(parts) > 1 and (
        "." in parts[0] or ":" in parts[0] or parts[0] == "localhost"
    )
    if had_host:
        parts = parts[1:]
    if len(parts) == 1 and not had_host:
        parts = ["library", *parts]
    return "/".join(parts).lower()


def image_of(raw_finding_json: object) -> str | None:
    """The image a finding was reported in, as the adapter stamped it.

    Read from the raw record because that is the one field that travels
    unchanged from the uploader to every place a `finding_id` is computed —
    ingestion, reprocessing and the adapters' own identity check — so all
    three read it the same way. `None` for anything that is not a container
    finding, and for one uploaded by a runner that predates the stamp, which
    then keeps its `v2-package` identity rather than failing.
    """
    if not isinstance(raw_finding_json, dict):
        return None
    image = raw_finding_json.get("image")
    if not isinstance(image, str):
        return None
    return image.strip() or None


def snippet_similarity(left: str | None, right: str | None) -> float:
    """How much code two snippets share, 0.0 to 1.0 (spec 05 §5b).

    Jaccard over the set of normalized non-empty lines: the lines they have
    in common, divided by the lines either of them has. Two empty snippets
    score 0.0 rather than 1.0 — "nothing in common" and "nothing at all" are
    different answers, and only one of them is evidence.

    **Not a second fingerprint.** Identity stays an exact hash (§5), because
    a fuzzy identity merges findings that are genuinely distinct and hiding a
    real finding is the worse of the two failures. This is only ever used to
    decide whether an operator's decision about one snippet should be carried
    onto another, and it is used with a floor *and* a margin so an ambiguous
    answer is refused rather than rounded.

    Jaccard rather than a character-level diff ratio, and the reason is
    measured. On the four snippets from `lifecycle.py` that produced this
    defect, `difflib.SequenceMatcher` scored the right successor 0.78 and the
    wrong one 0.69 — nine points apart, far too close to act on. Jaccard over
    lines scored them 0.75 and 0.35. Whole lines are also the unit an edit
    arrives in: the change that broke this inserted three of them.
    """
    left_lines = {line for line in normalize_snippet(left or "").splitlines() if line}
    right_lines = {line for line in normalize_snippet(right or "").splitlines() if line}
    union = left_lines | right_lines
    if not union:
        return 0.0
    return len(left_lines & right_lines) / len(union)


def identity_rule_of(raw_finding_json: object) -> str | None:
    """The identity rule an adapter declared for a finding, or None."""
    marker = _identity_marker(raw_finding_json)
    rule = marker.get("rule") if marker else None
    return rule if isinstance(rule, str) else None


def _identity_marker(raw_finding_json: object) -> dict[str, object] | None:
    if not isinstance(raw_finding_json, dict):
        return None
    marker = raw_finding_json.get(IDENTITY_KEY)
    return marker if isinstance(marker, dict) else None


def v2_predecessor_id(
    *,
    repo_full_name: str,
    capability: str,
    rule_id: str,
    file_path: str | None,
    symbol: str | None,
    code_snippet: str | None,
    line_start: int | None,
    raw_finding_json: object,
) -> str | None:
    """The id this `v3-snippet` finding had under `v2-snippet`, if different.

    Computed from the inputs the adapter recorded (`IDENTITY_KEY`), with the
    submitted value standing in for any it did not — it records only what
    changed. None for anything that is not a `v3-snippet` code finding (or a
    `v3-route-env` DAST finding, D-155, which records its old symbol: none),
    and for one whose identity the new rule left alone.

    This is the exact link D-139 rests on: no similarity, no threshold. It is
    what lets a decision move to the re-keyed finding even when the two
    snippets share one line out of five, which the content matcher in
    `lake/carry_forward.py` would rightly refuse.
    """
    marker = _identity_marker(raw_finding_json)
    if not marker or marker.get("rule") not in _REKEYED_RULES or not file_path:
        return None
    v2_symbol = marker.get("v2_symbol", symbol)
    v2_snippet = marker.get("v2_code_snippet", code_snippet)
    # The path the finding was stored under before a Concourse build-dir
    # prefix was stripped from it (TheHub #60734, D-160). Absent for every
    # finding whose path did not change.
    v2_path = marker.get("v2_file_path")
    old_id, new_id = (
        compute_finding_id(
            repo_full_name=repo_full_name,
            capability=capability,
            rule_id=rule_id,
            file_path=path,
            line_start=line_start,
            symbol=sym,
            code_snippet=snip,
        )[0]
        for path, sym, snip in (
            (
                v2_path if isinstance(v2_path, str) and v2_path else file_path,
                v2_symbol if isinstance(v2_symbol, str) else None,
                v2_snippet if isinstance(v2_snippet, str) else None,
            ),
            (file_path, symbol, code_snippet),
        )
    )
    return None if old_id == new_id else old_id


def alias_ids_of(raw_finding_json: object) -> tuple[str, ...]:
    """The advisory ids an adapter recorded as one vulnerability, sorted.

    Recorded by `adapters.atlas_osv` from the SARIF rule: its id and its
    `deprecatedIds`, which osv-scanner fills with every alias in the group
    the rule stands for. Empty for anything that recorded none.
    """
    marker = _identity_marker(raw_finding_json)
    aliases = marker.get("aliases") if marker else None
    if not isinstance(aliases, list):
        return ()
    return tuple(sorted({a.strip() for a in aliases if isinstance(a, str) and a.strip()}))


def alias_predecessor_ids(
    *,
    repo_full_name: str,
    capability: str,
    rule_id: str,
    package_name: str | None,
    image: str | None,
    raw_finding_json: object,
) -> list[str]:
    """The ids this dependency finding has under the other ids of its alias
    group (TheHub #63215).

    osv-scanner names a rule after one id of an alias group, and the rule id
    is part of a dependency finding's identity. Which id leads is the
    scanner's choice: osv-scanner 2.7 regrouped its aliases, so the same
    vulnerability in the same package can arrive under another member of
    the same group -- a new id, and the old one closes by absence, without
    the decision a person recorded against it.

    Identity itself is left alone. Keying on a canonical member instead
    would re-key every osv-scanner finding once, and again whenever OSV adds
    an alias that sorts first. This is the exact link instead, as
    `v2_predecessor_id` is for B-067: the ids the finding would have had if
    another member had led. The package (and a container's image) is held
    fixed, so a link never crosses packages; an alias group names one
    vulnerability, so it never crosses vulnerabilities either. Which of
    these ids is live, if any, is the lake's to say
    (`carry_forward.resolve_alias_predecessors`).

    Empty for anything that is not a dependency finding or recorded no
    aliases.
    """
    if not package_name:
        return []
    own = compute_finding_id(
        repo_full_name=repo_full_name,
        capability=capability,
        rule_id=rule_id,
        package_name=package_name,
        image=image,
    )[0]
    ids: list[str] = []
    for alias in alias_ids_of(raw_finding_json):
        candidate = compute_finding_id(
            repo_full_name=repo_full_name,
            capability=capability,
            rule_id=alias[:255],
            package_name=package_name,
            image=image,
        )[0]
        if candidate != own and candidate not in ids:
            ids.append(candidate)
    return ids


def _digest(*parts: str | None) -> str:
    joined = _SEP.join(_NULL if p is None else p for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def compute_finding_id(
    *,
    repo_full_name: str,
    capability: str,
    rule_id: str,
    address: str | None = None,
    port: int | None = None,
    file_path: str | None = None,
    symbol: str | None = None,
    code_snippet: str | None = None,
    line_start: int | None = None,
    package_name: str | None = None,
    title: str | None = None,
    image: str | None = None,
    identity_rule: str | None = None,
) -> tuple[str, str]:
    """Return ``(finding_id, fingerprint_version)``.

    Dispatch follows the table in spec 05 §5:

    - ``package_name`` set  -> dependency finding, keyed on the package.
      Excludes ``package_version``: a CVE that still applies after a bump is
      the same finding; one that no longer applies is retired by the normal
      absence-reconciliation path. With ``image`` as well (a container
      finding, see `FINGERPRINT_CONTAINER`) the image repository joins the
      key, so the same package in two images is two findings.
    - ``file_path`` set     -> code finding, keyed on the normalized snippet
      and enclosing symbol. Falls back to ``line_start`` only when the adapter
      gave us neither, and says so via the returned version.
    - ``address`` set       -> network finding, keyed on the asset, rule,
      address and port (spec 14 §5). Checked first: a network finding has no
      file, and the repo-level fallback would key every open port on a host
      to a single finding.
    - neither               -> repo-level finding, keyed on rule and title.
    """
    # Network findings first: they carry an address and no file, and the
    # repo-level fallback at the bottom would otherwise key every open port on
    # the same host to one finding.
    if address:
        return (
            _digest(
                "net",
                repo_full_name,
                capability,
                rule_id,
                address,
                None if port is None else str(port),
            ),
            FINGERPRINT_NETWORK,
        )

    if package_name and image:
        return (
            _digest(
                "dep-image", repo_full_name, capability, rule_id, package_name,
                image_repository(image),
            ),
            FINGERPRINT_CONTAINER,
        )

    if package_name:
        return (
            _digest("dep", repo_full_name, capability, rule_id, package_name),
            FINGERPRINT_DEPENDENCY,
        )

    if file_path:
        normalized = normalize_snippet(code_snippet) if code_snippet else ""
        if normalized or symbol:
            return (
                _digest(
                    "code", repo_full_name, capability, rule_id, file_path, symbol, normalized
                ),
                identity_rule
                if identity_rule is not None and identity_rule in _REKEYED_RULES
                else FINGERPRINT_V2_SNIPPET,
            )
        # Degraded: no anchor in the code itself, so identity is positional and
        # will churn on unrelated edits. Recorded, not hidden.
        return (
            _digest(
                "code-line",
                repo_full_name,
                capability,
                rule_id,
                file_path,
                None if line_start is None else str(line_start),
            ),
            FINGERPRINT_V1_LINE,
        )

    return (
        _digest("repo", repo_full_name, capability, rule_id, title),
        FINGERPRINT_REPO_LEVEL,
    )
