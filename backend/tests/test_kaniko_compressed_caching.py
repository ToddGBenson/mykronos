"""kaniko holds less in memory on thehub/build and image-refresh (TheHub #62896).

thehub/build #280, #285 and #299 and mykronos/image-refresh #45 were all
SIGKILLed (exit 137) at kaniko's "Taking snapshot of full filesystem", on
Windows-host workers hard-capped at 3 GiB with no swap. Neither task can take
a memory limit there, and neither can move to the Linux workers, which cannot
reach the registry.

publish-frontend met the same kill and got `--compressed-caching=false`
(TheHub #61246, commit 0b4bbed4): kaniko's documented setting for a build that
runs out of memory, which stops it holding each layer compressed in memory.
It has not been killed since. These pin the same flag on the executor command
itself (not a comment, not a later line) of every kaniko call in these jobs,
including thehub.yml's image-refresh copy, so the next edit cannot drop it.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PIPELINES = ROOT / "deploy" / "concourse" / "pipelines"
EXECUTOR = "/kaniko/executor"
FLAG = "--compressed-caching=false"

# (pipeline, job, task): every kaniko call TheHub #62896 covers.
CALLS = [
    ("thehub.yml", "build", "kaniko"),
    ("thehub.yml", "image-refresh", "build"),
    ("mykronos.yml", "image-refresh", "build"),
    # The precedent, held to the same reading of the command.
    ("mykronos.yml", "publish-frontend", "kaniko"),
]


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


def _script(pipeline: str, job: str, task: str) -> str:
    doc: dict[str, Any] = yaml.safe_load((PIPELINES / pipeline).read_text(encoding="utf-8"))
    plan = next(j for j in doc["jobs"] if j["name"] == job)["plan"]
    step = next(s for s in _tasks(plan) if s["task"] == task)
    return str(step["config"]["run"]["args"][-1])


def _executor_calls(script: str) -> list[list[str]]:
    """The arguments of each executor command, its continuation lines joined.

    Only what the shell runs: a `#` comment ends the reading of a line, as
    it does for the shell, and the command ends at the first line that is
    not continued with a trailing backslash.
    """
    calls: list[list[str]] = []
    lines = script.splitlines()
    for n, line in enumerate(lines):
        if not line.strip().startswith(EXECUTOR):
            continue
        words: list[str] = []
        for cont in lines[n:]:
            code = cont.split(" #", 1)[0].rstrip()
            continued = code.endswith("\\")
            words += code.rstrip("\\").split()
            if not continued:
                break
        calls.append(words)
    return calls


@pytest.mark.parametrize(("pipeline", "job", "task"), CALLS)
def test_every_kaniko_call_turns_compressed_caching_off(
    pipeline: str, job: str, task: str
) -> None:
    calls = _executor_calls(_script(pipeline, job, task))
    assert calls, f"{pipeline} {job}/{task} no longer calls {EXECUTOR}"
    for words in calls:
        assert FLAG in words, (
            f"{pipeline} {job}/{task} runs kaniko without {FLAG}: it holds each "
            "layer compressed in memory, and thehub/build #299 and image-refresh "
            "#45 were SIGKILLed taking the snapshot on a 3 GiB worker "
            f"(TheHub #62896).\n{' '.join(words)}"
        )


@pytest.mark.parametrize(("pipeline", "job", "task"), CALLS)
def test_the_reason_is_cited_beside_it(pipeline: str, job: str, task: str) -> None:
    assert "#61246" in _script(pipeline, job, task), (
        f"{pipeline} {job}/{task}: the flag's reason (TheHub #61246) is not stated"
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
