"""Every kaniko call in every pipeline holds less in memory (TheHub #62896, #62897).

thehub/build #280, #285 and #299 and mykronos/image-refresh #45 were all
SIGKILLed (exit 137) at kaniko's "Taking snapshot of full filesystem", on
Windows-host workers hard-capped at 3 GiB with no swap. Neither task can take
a memory limit there, and neither can move to the Linux workers, which cannot
reach the registry.

publish-frontend met the same kill and got `--compressed-caching=false`
(TheHub #61246, commit 0b4bbed4): kaniko's documented setting for a build that
runs out of memory, which stops it holding each layer compressed in memory.
It has not been killed since. #62896 gave thehub/build and both image-refresh
builds the flag; #62897 gave it to publish-backend and containers'
build-tool-images, the last two on the same workers.

These no longer name the calls they cover. They find every task in every
pipeline whose script runs the kaniko executor and pin the flag on the
executor command itself (not a comment, not a later line), so a kaniko call
added later cannot miss it. A floor of known calls keeps the discovery honest,
and a raw-text count catches a call the YAML walk does not reach.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PIPELINES = ROOT / "deploy" / "concourse" / "pipelines"
EXECUTOR = "/kaniko/executor"
FLAG = "--compressed-caching=false"

# A shell comment starts at a `#` that begins a word: at the start of the
# line or after whitespace (a space or a tab). `a#b` is not a comment.
_COMMENT = re.compile(r"(^|\s)#.*$")

# The floor: kaniko calls known to exist. Discovery must find at least these,
# so a reader that finds nothing cannot pass by having nothing to check.
KNOWN = {
    ("thehub.yml", "build", "kaniko"),
    # TheHub #63480: build deploy-tool/ and push estate/stack-deploy, on the
    # same worker as `build`, so under the same snapshot memory.
    ("thehub.yml", "deploy-tool", "kaniko"),
    ("thehub.yml", "image-refresh", "build"),
    ("mykronos.yml", "image-refresh", "build"),
    ("mykronos.yml", "publish-frontend", "kaniko"),
    ("mykronos.yml", "publish-backend", "kaniko"),
    ("mykronos.yml", "containers", "build-tool-images"),
}


def _tasks(node: Any) -> Iterator[dict[str, Any]]:
    """Every task step under a plan, through do/in_parallel/try and hooks."""
    if isinstance(node, dict):
        if "task" in node:
            yield node
        for value in node.values():
            yield from _tasks(value)
    elif isinstance(node, list):
        for value in node:
            yield from _tasks(value)


def _code(line: str) -> str:
    """What the shell runs of one line: the comment, if any, removed."""
    return _COMMENT.sub("", line).rstrip()


def _executor_calls(script: str) -> list[list[str]]:
    """The arguments of each executor command, its continuation lines joined.

    Only what the shell runs: a comment ends the reading of a line, as it
    does for the shell, and the command ends at the first line that is not
    continued with a trailing backslash. A call need not start its line
    (`rc=0; /kaniko/executor ...`), so the words start at the executor.
    """
    calls: list[list[str]] = []
    lines = script.splitlines()
    for n, line in enumerate(lines):
        first = _code(line).split()
        if EXECUTOR not in first:
            continue
        words: list[str] = []
        for cont in lines[n:]:
            code = _code(cont)
            continued = code.endswith("\\")
            words += code.rstrip("\\").split()
            if not continued:
                break
        calls.append(words[words.index(EXECUTOR) :])
    return calls


def _scripts(doc: dict[str, Any]) -> Iterator[tuple[str, str, str]]:
    """(job, task, script) for every inline task script in a pipeline."""
    for job in doc.get("jobs") or []:
        for step in _tasks(job.get("plan") or []):
            config = step.get("config")
            if not isinstance(config, dict):
                continue
            args = (config.get("run") or {}).get("args") or []
            yield job["name"], str(step["task"]), "\n".join(str(a) for a in args)


def _discover() -> dict[tuple[str, str, str], str]:
    """Every task, in every pipeline, whose script runs the kaniko executor."""
    found: dict[tuple[str, str, str], str] = {}
    for path in sorted(PIPELINES.glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for job, task, script in _scripts(doc):
            if _executor_calls(script):
                found[(path.name, job, task)] = script
    return found


KANIKO = _discover()


def _id(call: tuple[str, str, str]) -> str:
    return f"{call[0]}:{call[1]}/{call[2]}"


def test_discovery_finds_every_known_kaniko_call() -> None:
    missing = sorted(KNOWN - KANIKO.keys())
    assert not missing, (
        f"no kaniko executor call found in {missing}: the job or task was renamed "
        "or moved, or the reader no longer sees the call. Update KNOWN only if the "
        "call is really gone."
    )


@pytest.mark.parametrize("pipeline", sorted(p.name for p in PIPELINES.glob("*.yml")))
def test_the_walk_reaches_every_call_in_the_file(pipeline: str) -> None:
    """A call the YAML walk does not reach (a resource, a file task) is unpinned."""
    raw = (PIPELINES / pipeline).read_text(encoding="utf-8").splitlines()
    in_file = sum(_code(line).split().count(EXECUTOR) for line in raw)
    walked = sum(
        len(_executor_calls(script)) for (p, _, _), script in KANIKO.items() if p == pipeline
    )
    assert in_file == walked, (
        f"{pipeline} runs {EXECUTOR} {in_file} time(s) but the task walk found "
        f"{walked}: a kaniko call sits where these tests do not check it"
    )


@pytest.mark.parametrize("call", sorted(KANIKO), ids=_id)
def test_every_kaniko_call_turns_compressed_caching_off(call: tuple[str, str, str]) -> None:
    for words in _executor_calls(KANIKO[call]):
        assert FLAG in words, (
            f"{_id(call)} runs kaniko without {FLAG}: it holds each layer "
            "compressed in memory, and thehub/build #299 and image-refresh #45 "
            "were SIGKILLed taking the snapshot on a 3 GiB worker "
            f"(TheHub #61246, #62896, #62897).\n{' '.join(words)}"
        )


@pytest.mark.parametrize("call", sorted(KANIKO), ids=_id)
def test_the_reason_is_cited_beside_it(call: tuple[str, str, str]) -> None:
    assert "#61246" in KANIKO[call], (
        f"{_id(call)}: the flag's reason (TheHub #61246) is not stated"
    )


def test_the_reading_sees_a_flag_that_is_dropped() -> None:
    """Guard on the reader: a comment or an uncontinued line is not the command."""
    script = (
        f"{EXECUTOR} \\\n"
        "  --context x \\\n"
        "  --single-snapshot  # --compressed-caching=false\n"
        "  --compressed-caching=false\n"
    )
    assert _executor_calls(script) == [[EXECUTOR, "--context", "x", "--single-snapshot"]]


def test_the_reading_strips_a_tab_comment_and_keeps_a_hash_inside_a_word() -> None:
    """Guard on the reader: a tab starts a comment too; `a#b` is one word."""
    script = f"{EXECUTOR} --label=a#b\t# --compressed-caching=false\n"
    assert _executor_calls(script) == [[EXECUTOR, "--label=a#b"]]


def test_the_reading_sees_a_call_that_does_not_start_its_line() -> None:
    """Guard on the reader: `rc=0; /kaniko/executor ...` is still a call."""
    script = f"rc=0; {EXECUTOR} --context x || rc=$?\n# {EXECUTOR} in a comment\n"
    assert _executor_calls(script) == [[EXECUTOR, "--context", "x", "||", "rc=$?"]]
