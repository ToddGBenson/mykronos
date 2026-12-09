"""Which model reviews a pull request, and whose approval of one counts (D-184).

TheHub #62418, operator decision Q2(a) of 2026-12-01: pull requests get a
platform reviewer chosen per pull request, a model other than the one that
built the change. `reviewer_model` (D-167) is the model most agents build
with, so it cannot be that reviewer: `pull_request_reviewer_model` is.

**Builder text never picks the reviewer** (B5 of the 12-01 review of #1246).
GitHub cannot say which model wrote a commit (spec 34 §1.2), and everything
the change says about its builder - a `Co-Authored-By:` trailer, a
`Built-by:` line in the description - is written by the builder. So the
reviewer is the one setting's model for every pull request, and what the
change says can only take it away, never swap it for another:

- a change that names the reviewer's own model gets no agent reviewer;
- a change that does not name a builder model for every commit of its own
  (a trailer naming Claude with no model, a commit naming none, a commit
  list GitHub cut short, a change made only of merges) gets no agent
  reviewer either, because leaving a name out must not do better than
  writing the reviewer's;
- a person approves both.

A builder who writes another model's name on a build by the reviewer's own
model is not caught: that is the residual of reading claims, and it is why
the reviewer model must be one no builder is dispatched with (D-184).

It is enforced in three places, each reading the settings itself: when the
reviewer is started (`pick`, from `reviewer.run_review`), when any agent
approval is recorded (`approval_refusal`, from `engine.decide`), and when an
approval is carried to a new head (`pull_requests.carry`). A person's
approval is not affected.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

#: `pull_request_reviewer_rule` values. `per_pr` is Q2(a), the decided
#: policy; `person` gives every pull request to a person (the rollback).
#: Anything else picks no reviewer: the rule fails closed.
PER_PR = "per_pr"
PERSON = "person"
RULES = (PER_PR, PERSON)

#: The model families a name is read for. A name with "Claude" in it and
#: none of these ("Claude Code", a bare "Claude") names no model.
FAMILIES = ("opus", "sonnet", "haiku", "fable")

#: Read by string comparison, never a pattern with overlapping quantifiers:
#: the text is the builder's, and a quadratic pattern on a 40,000-character
#: line blocked the event loop for seconds (B1 of the #1322 review).
_TRAILER_PREFIXES = ("co-authored-by:",)
_BUILT_BY_PREFIXES = ("built-by:", "built by:")
#: A trailer or Built-by line longer than this, or a name longer than
#: `MAX_NAME`, names no model: the change goes to a person.
MAX_LINE = 500
MAX_NAME = 80
_AGENT_WORD = re.compile(r"(?i)\b(claude|anthropic)\b")
#: Authors whose commits carry no model trailer, when GitHub verified the
#: commit's signature and either GitHub committed it (`web-flow`) or the
#: pull request is the bot's own. The author login is read from the email,
#: which the signature does not cover (S1 of the #1322 review).
BOT_AUTHORS = frozenset({"dependabot[bot]"})
GITHUB_COMMITTER = "web-flow"


def current_settings() -> Any:
    """The settings the rule is read from where no caller passes them."""
    from mykronos.config import get_settings

    return get_settings()


def model_keys(name: str) -> list[str]:
    """Each model a name mentions, as family plus version.

    'Claude Opus 5.5' and its exact id both become 'opus-5-5'; 'Claude Fable'
    becomes 'fable', which matches every Fable. 'Claude Code' becomes nothing.
    """
    tokens = re.findall(r"[a-z]+|[0-9]+", name.lower())
    keys: list[str] = []
    for i, token in enumerate(tokens):
        if token not in FAMILIES:
            continue
        version: list[str] = []
        for following in tokens[i + 1 : i + 4]:
            if not following.isdigit():
                break
            version.append(str(int(following[:6])))  # '05' is 5
        keys.append("-".join([token, *version]))
    return keys


def same_model(a: str, b: str) -> bool:
    """Whether two keys can name one model: the same family, and versions
    equal as far as the shorter one goes ('fable' is every Fable)."""
    ta, tb = a.split("-"), b.split("-")
    n = min(len(ta), len(tb))
    return bool(a) and bool(b) and ta[:n] == tb[:n]


def _field(line: str, prefixes: tuple[str, ...], *, email: bool) -> tuple[str | None, str]:
    """(the value of a trailer-like line, or None; what is wrong with it, or "")."""
    stripped = line.strip()
    lowered = stripped[:20].lower()
    prefix = next((p for p in prefixes if lowered.startswith(p)), None)
    if prefix is None:
        return None, ""
    if len(stripped) > MAX_LINE:
        return None, f"a {prefix[:-1]} line over {MAX_LINE} characters"
    value = stripped[len(prefix) :].strip()
    if email:
        if not value.endswith(">") or "<" not in value:
            return None, ""
        value = value.rpartition("<")[0].strip()
    if not value:
        return None, ""
    if len(value) > MAX_NAME:
        return None, f"a name over {MAX_NAME} characters"
    return value, ""


def _read(
    text: str, prefixes: tuple[str, ...], *, email: bool
) -> tuple[list[str], str]:
    """Every value `text` gives under `prefixes`, and the first problem."""
    values: list[str] = []
    problem = ""
    for line in text.splitlines():
        value, wrong = _field(line, prefixes, email=email)
        if value is not None:
            values.append(value)
        problem = problem or wrong
    return values, problem


def _names(values: Iterable[str]) -> tuple[set[str], set[str]]:
    """(names that name a model, agent names that name none)."""
    named: set[str] = set()
    unnamed: set[str] = set()
    for raw in values:
        value = raw.strip()
        if model_keys(value):
            named.add(value)
        elif _AGENT_WORD.search(value):
            unnamed.add(value)
    return named, unnamed


def builders(
    commits: Iterable[Any], body: str | None, *, truncated: bool, pr_author: str = ""
) -> dict[str, Any]:
    """What the change says built it, as evidence fields.

    `builder_models` is every model named; `builder_models_complete` is
    whether every commit of the change's own names one, and `builder_models_gap`
    says why not. A merge commit needs no name of its own, nor does a commit
    `BOT_AUTHORS` signed, but a change needs at least one commit that is
    not a merge."""
    names: set[str] = set()
    gap = "GitHub listed fewer commits than the pull request has" if truncated else ""
    own = 0
    for commit in commits:
        sha = str(getattr(commit, "sha", ""))[:12]
        values, problem = _read(
            str(getattr(commit, "message", "") or ""), _TRAILER_PREFIXES, email=True
        )
        if problem and not gap:
            gap = f"commit {sha} has {problem}"
        found, unnamed = _names(values)
        names |= found
        if unnamed and not gap:
            gap = f"commit {sha} names {sorted(unnamed)[0]!r}, which is no model"
        if len(getattr(commit, "parents", ()) or ()) > 1:
            continue
        own += 1
        if found:
            continue
        signed = getattr(commit, "verified", False) is True
        committed = (
            getattr(commit, "committer_login", "") == GITHUB_COMMITTER or pr_author in BOT_AUTHORS
        )
        if signed and committed and getattr(commit, "author_login", "") in BOT_AUTHORS:
            continue
        if not gap:
            gap = f"commit {sha} names no builder model"
    if not own and not gap:
        gap = "the pull request has no commit of its own, only merges"
    values, problem = _read(body or "", _BUILT_BY_PREFIXES, email=False)
    if problem and not gap:
        gap = f"the description has {problem}"
    found, unnamed = _names(values)
    names |= found
    if unnamed and not gap:
        gap = f"the description's Built-by names {sorted(unnamed)[0]!r}, which is no model"
    return {
        "builder_models": sorted(names),
        "builder_models_complete": not gap,
        "builder_models_gap": gap,
    }


def rule(settings: Any) -> str:
    """The rule's value; unset is `per_pr`, and anything else is kept as it
    is, so it picks no reviewer."""
    value = getattr(settings, "pull_request_reviewer_rule", None)
    return PER_PR if value is None else str(value).strip().lower()


def pull_request_model(settings: Any) -> str | None:
    """The model that reviews pull requests under the rule, before any one
    change is read; None when no agent does."""
    if rule(settings) != PER_PR:
        return None
    model = str(getattr(settings, "pull_request_reviewer_model", "") or "").strip()
    return model if model_keys(model) else None


def pick(settings: Any, evidence: Mapping[str, Any]) -> tuple[str | None, str]:
    """(the model that reviews this change, why); None when a person must."""
    current = rule(settings)
    if current not in RULES:
        return None, f"pull_request_reviewer_rule {current!r} is not one of {', '.join(RULES)}"
    if current == PERSON:
        return None, "pull_request_reviewer_rule is person: a person approves every pull request"
    model = pull_request_model(settings)
    if model is None:
        return None, "pull_request_reviewer_model names no model the rule can compare"
    if "builder_models" not in evidence or "builder_models_complete" not in evidence:
        return None, "the evidence predates the reviewer rule and does not say who built the change"
    if evidence.get("builder_models_complete") is not True:
        gap = str(evidence.get("builder_models_gap") or "not every commit names its builder model")
        return None, f"the change does not name every builder ({gap})"
    named = [str(n) for n in evidence.get("builder_models") or []]
    # Any version of the reviewer's family is the reviewer's own (a nit of
    # the #1322 review: 'Fable 4' or 'Fable 05.2' must not slip past).
    own = {k.split("-")[0] for k in model_keys(model)}
    clash = [n for n in named if any(k.split("-")[0] in own for k in model_keys(n))]
    if clash:
        return None, f"the change names {', '.join(clash)}, the reviewer's own model"
    return model, f"rule {PER_PR}; the change names {', '.join(named) or 'no model (a signed bot)'}"


def approval_refusal(
    settings: Any, evidence: Mapping[str, Any], provenance: Mapping[str, Any]
) -> str | None:
    """Why an agent's approval of this change does not count, or None.

    It counts only from the model `pick` names for the change: by the family
    the reviewer was started as, and by the model that answered, if recorded."""
    chosen, why = pick(settings, evidence)
    if chosen is None:
        return f"no agent may approve this pull request: {why}"
    family = str(provenance.get("family") or "")
    served = str(provenance.get("model") or "")
    if family != chosen:
        return (
            f"the approving agent runs {family or 'an unrecorded model'}, and the rule "
            f"picks {chosen} for this pull request"
        )
    want = model_keys(chosen)
    if served and not (
        model_keys(served) and all(any(same_model(k, w) for w in want) for k in model_keys(served))
    ):
        return f"the model that answered was {served}, not {chosen}"
    return None
