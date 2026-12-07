"""Why a failing CI job failed (TheHub #60913).

The CI page named failing jobs and nothing more, so the answer to "why" was
always somewhere else. These pin the three things that make the answer worth
showing on this page: it names the step and the error the job raised, it
never carries other log output (logs here can hold resolved secrets), and it
degrades to "reason unavailable" instead of failing the page.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from mykronos import ci_why
from mykronos.ci import JobStatus
from mykronos.ci_why import (
    MAX_EXPLAINED,
    ConcourseWhyReader,
    FailureWhy,
    WhyCache,
    clean,
    explain_failures,
    github_why,
    mask_credentials,
    step_names,
    why_from_events,
    why_from_run,
)
from mykronos.github.client import (
    CheckAnnotation,
    FakeGitHubClient,
    GitHubError,
    WorkflowJob,
    WorkflowRun,
    WorkflowStep,
)

REPO = "example-org/example-repo"
BUILD_URL = "http://ci.example.test/teams/main/pipelines/p/jobs/sast/builds/7"

PLAN = {
    "schema": "exec.v2",
    "plan": {
        "id": "a0",
        "on_failure": {
            "step": {"id": "a9", "task": {"name": "notify"}},
        },
        "do": [
            {"id": "a1", "get": {"name": "source", "type": "git"}},
            {"id": "a2", "task": {"name": "scan"}},
            {"id": "a3", "task": {"name": "upload"}},
        ],
    },
}


def _event(kind: str, data: dict[str, Any]) -> list[str]:
    return ["event: event", "data: " + json.dumps({"event": kind, "data": data}), ""]


def _log(origin: str, payload: str) -> list[str]:
    return _event("log", {"origin": {"id": origin}, "payload": payload})


def _finish(origin: str, status: int, kind: str = "finish-task") -> list[str]:
    return _event(kind, {"origin": {"id": origin}, "exit_status": status})


def _stream(*parts: list[str]) -> list[str]:
    lines: list[str] = []
    for part in parts:
        lines.extend(part)
    return [*lines, "event: end", ""]


class TestCleaning:
    @pytest.mark.parametrize(
        "secret",
        [
            "ghs_" + "A" * 36,
            "github_pat_" + "B" * 30,
            "mka_" + "c" * 20,
            "hvs." + "D" * 24,
            "AKIA" + "E" * 16,
        ],
    )
    def test_a_credential_shape_is_masked(self, secret: str) -> None:
        cleaned = clean(f"upload refused for {secret} today")

        assert secret not in cleaned
        assert "[redacted]" in cleaned

    def test_a_key_value_secret_keeps_its_name_and_loses_its_value(self) -> None:
        cleaned = clean("HUB_TOKEN=s3cr3t-value-here failed")

        assert "s3cr3t-value-here" not in cleaned
        assert "HUB_TOKEN=[redacted]" in cleaned

    def test_credentials_in_a_url_are_masked(self) -> None:
        cleaned = clean("fatal: could not read https://user:hunter22@git.example.test/x")

        assert "hunter22" not in cleaned

    def test_escapes_and_control_characters_do_not_survive(self) -> None:
        cleaned = clean("\x1b[31mred\x1b[0m\x07 text")

        assert cleaned == "red text"

    def test_it_is_bounded(self) -> None:
        assert len(clean("x" * 5000)) <= ci_why.MAX_MESSAGE_LENGTH


#: Synthetic credentials, built from parts so no literal looks like a live key.
GLUEABLE = [
    pytest.param("ghp_" + "A" * 36, id="github token"),
    pytest.param("github_pat_" + "B" * 30, id="github fine-grained token"),
    pytest.param("mka_" + "c" * 20, id="mykronos token"),
    pytest.param("hvs." + "D" * 24, id="vault token"),
    pytest.param("sk-ant-" + "e" * 24, id="anthropic key"),
    pytest.param("AKIA" + "F" * 16, id="aws access key id"),
    pytest.param("xoxb-" + "g" * 20, id="slack token"),
    pytest.param("eyJ" + "h" * 10 + "." + "i" * 10 + "." + "j" * 10, id="jwt"),
]


class TestACredentialGluedToAWordIsStillMasked:
    """TheHub #62782 N6: the credential shapes began with `\\b`, which holds
    only between a word character and a non-word one. `x_ghp_...` has an
    underscore, a word character, in front, so it was not a boundary and the
    token was shown. `ci_why.clean` shares the shapes, so it had the same hole."""

    @pytest.mark.parametrize("glue", ["x_", "x", "7", "_", "_x_", "a.b_"])
    @pytest.mark.parametrize("secret", GLUEABLE)
    def test_a_credential_after_a_word_character_is_masked(self, glue: str, secret: str) -> None:
        text = f"tests/test_a.py::test_one[{glue}{secret}]"

        masked = mask_credentials(text)

        assert secret not in masked
        assert "[redacted]" in masked

    @pytest.mark.parametrize("secret", GLUEABLE)
    def test_clean_masks_it_too(self, secret: str) -> None:
        assert secret not in clean(f"upload refused for x_{secret} today")

    @pytest.mark.parametrize("secret", GLUEABLE)
    def test_one_after_a_space_is_masked_as_before(self, secret: str) -> None:
        assert mask_credentials(f"refused for {secret} today") == "refused for [redacted] today"

    def test_the_text_around_a_glued_credential_is_kept(self) -> None:
        assert mask_credentials("id x_ghp_" + "A" * 20 + " end") == "id x_[redacted] end"


#: A timing shorter than this is mostly the clock and the scheduler, so every
#: timed batch is grown until it takes at least this long (TheHub #63042).
_MIN_TIMING = 0.005
#: Rounds per size. Each round times every size once, in turn, so a burst of
#: contention costs each size about the same instead of landing on one side.
_ROUNDS = 7
#: One call over this long is a failure, not a slow sample: a quadratic masker
#: on 16 KB of hostile text must end the test, not stall the lane.
_CALL_CAP = 2.0
_MAX_CALLS = 1 << 20


def _over_the_cap(per_call: float, size: int) -> str:
    return f"one call on {size} bytes took {per_call:.1f} s, over the {_CALL_CAP:g} s cap"


def _calls_for(fn: Callable[[str], str], text: str) -> int:
    """How many calls make one timed batch last at least `_MIN_TIMING`."""
    calls = 1
    while True:
        start = time.perf_counter()
        for _ in range(calls):
            fn(text)
        elapsed = time.perf_counter() - start
        assert elapsed / calls < _CALL_CAP, _over_the_cap(elapsed / calls, len(text))
        if elapsed >= _MIN_TIMING or calls >= _MAX_CALLS:
            return calls
        calls *= 2


def _best_of_each(
    fn: Callable[[str], str], texts: list[str], *, rounds: int = _ROUNDS
) -> list[float]:
    """The fastest per-call time for each text: the sample least disturbed by
    whatever else the machine was doing.

    Each batch is sized to last at least `_MIN_TIMING`, the rounds interleave
    the texts, and the collector is off while timing, so a pause lands on one
    sample and not on a whole size."""
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        calls = [_calls_for(fn, text) for text in texts]
        best = [float("inf")] * len(texts)
        for _ in range(rounds):
            for i, text in enumerate(texts):
                start = time.perf_counter()
                for _ in range(calls[i]):
                    fn(text)
                per_call = (time.perf_counter() - start) / calls[i]
                assert per_call < _CALL_CAP, _over_the_cap(per_call, len(text))
                best[i] = min(best[i], per_call)
        return best
    finally:
        if was_enabled:
            gc.enable()


#: The text grows to about 4 and about 16 times its first size. Linear work
#: costs about 4 and 15 to 17 times as much, quadratic work about 16 and 256.
#: Only the 16x reading can fail the check, at 64: four times the linear figure
#: and still under the quadratic one. The 4x reading is advisory: it is
#: measured and shown in the failure message, never asserted on. TheHub #63042:
#: for n^k growth a 4x reading of 12 or more implies a 16x reading of at least
#: 143, so a 4x bound of 12 caught nothing the 16x bound missed (every old
#: pattern is caught at 16x in 15 of 15 runs: 230 to 251 for the key-value
#: pattern, 191 to 213 for the JWT one), and it was a flake risk: CI has read
#: 10.5 at 4x on a linear masker, and the old JWT pattern reads only 12.2 to
#: 13.2 there. CI also read 33.0 at 16x on a linear masker, so the old 32 left
#: no room for a loaded runner.
_GROWTH_BOUND = 64


def _assert_grows_linearly(
    fn: Callable[[str], str],
    build: Callable[[int], str],
    name: str,
    *,
    sizes: tuple[int, int, int],
    rounds: int = _ROUNDS,
) -> None:
    """Fail when `fn` costs `_GROWTH_BOUND` times as much or more on about 16
    times the text.

    The reading at about 4 times the text is measured and put in the failure
    message for context, but never asserted on (see `_GROWTH_BOUND`). A 16x
    reading over the bound is measured once more, the first size alongside it,
    and fails only if the second measurement is over the bound too (TheHub
    #63042: one loaded run in twenty read 33.7 against 32 on the 16 KB input,
    a burst that hit the 16 KB rounds and missed the 1 KB ones). Quadratic work
    is over the bound every time it is measured, so it still fails. Whether a
    re-measure happens depends on the 16x reading alone."""
    first = [build(size) for size in sizes]
    times = _best_of_each(fn, first, rounds=rounds)
    if times[2] / times[0] < _GROWTH_BOUND:
        return
    again = _best_of_each(fn, [first[0], first[2]], rounds=rounds)
    took, base = again[1], again[0]
    assert took / base < _GROWTH_BOUND, (
        f"{name}: {sizes[2]} bytes took {took * 1000:.2f} ms against "
        f"{base * 1000:.2f} ms for {sizes[0]}, {took / base:.1f} times as long "
        f"(limit {_GROWTH_BOUND}), and the first measurement was over it as well: "
        f"{times[2] / times[0]:.1f} times (advisory: {sizes[1]} bytes read "
        f"{times[1] / times[0]:.1f} times as long as {sizes[0]})"
    )


def _repeat(unit: str, size: int) -> str:
    return (unit * (size // len(unit) + 1))[:size]


#: One input shape per credential shape, and the hostile layouts of the
#: key-value shape, each built to size. `token` x 819 is 4095 bytes, the
#: largest `detail` the check-run schema accepts, and cost about 74 ms in the
#: review of #1263 against about 1 ms for an ordinary test id.
SCALING_INPUTS: dict[str, Callable[[int], str]] = {
    "token repeated": lambda n: _repeat("token", n),
    "api_key repeated": lambda n: _repeat("api_key", n),
    "apikey repeated": lambda n: _repeat("apikey", n),
    "x_token repeated": lambda n: _repeat("x_token", n),
    "Secret_Password repeated": lambda n: _repeat("Secret_Password_", n),
    "api-key repeated": lambda n: _repeat("api-key", n),
    "token= repeated": lambda n: _repeat("token=", n),
    "token: repeated": lambda n: _repeat("token: ", n),
    "quoted values": lambda n: _repeat('token="a" ', n),
    "unterminated quotes": lambda n: _repeat('token="', n),
    "a= repeated": lambda n: _repeat("a=", n),
    "blanks then key": lambda n: " " * (n - 5) + "token",
    "key then blanks": lambda n: "token" + " " * (n - 5),
    "key= then blanks": lambda n: "token=" + " " * (n - 6),
    "bearer repeated": lambda n: _repeat("Bearer ", n),
    "url credentials": lambda n: _repeat("://a:b", n),
    "github prefix": lambda n: _repeat("ghp_", n),
    "jwt prefix": lambda n: _repeat("eyJaaaaaaaa.", n),
    # TheHub #62924: every eyJ in a run was a start that scanned to the run's end.
    "eyJ repeated": lambda n: _repeat("eyJ", n),
    "eyJ- repeated": lambda n: _repeat("eyJ-", n),
    "eyJ_ repeated": lambda n: _repeat("eyJ_", n),
    "eyJ then dots": lambda n: _repeat("eyJaaaaaaaa.eyJaaaaaaaa..", n),
    "eyJ one dot": lambda n: "eyJ" * (n // 6) + "." + "eyJ" * (n // 6),
}


class TestMaskingIsLinear:
    """TheHub #62782 N1, and #62924 for the JWT shape: `mask_credentials` ran on
    the event loop and the key-value shape was quadratic in a word that repeats
    a keyword, the JWT shape in a run that repeats `eyJ`.

    Moving it to a thread would not have helped: the regex engine holds the
    GIL for the whole of a match, so the loop is stalled for as long as the
    match runs, in a thread or not. The cost has to come out of the pattern.

    The test is about growth, not about a speed, so it holds on a slow runner:
    the same input at three sizes, 1023, 4095 and 16383 bytes. Linear work
    takes about 4 and 16 times as long on 4 and 16 times the text, quadratic
    takes about 16 and 256, and the bound sits between at 64 on the 16x reading
    (the 4x reading is advisory, never asserted). Each size
    is the best of seven rounds that interleave the sizes, each timing lasts at
    least 5 ms and the collector is off (TheHub #63042: a loaded runner turned
    1 ms timings into 8.5 times, build 566), and `TestTheGrowthCheckCatchesTheOldPattern`
    shows the same check failing on the quadratic patterns it replaced.
    """

    SIZES = (1023, 4095, 16383)

    @pytest.mark.parametrize("name", list(SCALING_INPUTS))
    def test_four_times_the_text_costs_about_four_times_as_long(self, name: str) -> None:
        _assert_grows_linearly(mask_credentials, SCALING_INPUTS[name], name, sizes=self.SIZES)


#: The key-value pattern as it was before #62782, kept here as the reference
#: the rewrite must agree with: what it masks is not changed, only how long
#: it takes.
_OLD_KEY_VALUE = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:token|secret|password|passwd|api[_-]?key)[A-Za-z0-9_]*)"
    r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
)

#: Pieces that build identifiers, separators and values for the comparison.
#: None can form another credential shape (no `ghp_`, `://`, `bearer`), so
#: the key-value pattern alone decides what is masked.
_FRAGMENTS = [
    "token", "secret", "password", "passwd", "api", "key", "api_key", "apikey", "api-key",
    "TOKEN", "Api-Key", "x", "ab", "9", "_", "-", ".", "=", ":", " ", "  ", "\t", "\n",
    '"', "'", "é", "中", "/", "[", "]", "v", "tokenx", "xtoken",
]


class TestTheGrowthCheckCatchesTheOldPattern:
    """TheHub #63042: a check made load-tolerant is only worth having if it
    still fails on the code it guards against. These run the same assertion as
    `TestMaskingIsLinear` on the quadratic patterns #62782 and #62924 replaced
    (`_OLD_KEY_VALUE`, `_OLD_JWT`), which must fail it, on the 16x bound alone:
    the 4x reading is advisory, so each must be caught by "limit 64" (the 16x
    reading) and by nothing else, not the per-call cap either. Smaller sizes
    and fewer rounds keep the quadratic run short; the growth is already past
    the bound there."""

    SIZES = (255, 1023, 4095)

    @staticmethod
    def _old_key_value(text: str) -> str:
        return _OLD_KEY_VALUE.sub(ci_why._mask, text)

    @staticmethod
    def _old_jwt(text: str) -> str:
        return _OLD_JWT.sub(ci_why._mask, text)

    #: The 16x bound alone: `match` is the bound's own message, and it ends
    #: with the limit, which the per-call cap's message does not.
    _CAUGHT_AT_16X = r"4095 bytes took .* \(limit 64\), and the first measurement was over it"

    @pytest.mark.parametrize("name", ["token repeated", "x_token repeated"])
    def test_the_key_value_pattern_before_62782_fails_the_16x_bound(self, name: str) -> None:
        with pytest.raises(AssertionError, match=self._CAUGHT_AT_16X):
            _assert_grows_linearly(
                self._old_key_value, SCALING_INPUTS[name], name, sizes=self.SIZES, rounds=3
            )

    def test_the_jwt_pattern_before_62924_fails_the_16x_bound(self) -> None:
        with pytest.raises(AssertionError, match=self._CAUGHT_AT_16X):
            _assert_grows_linearly(
                self._old_jwt, SCALING_INPUTS["eyJ repeated"], "eyJ repeated",
                sizes=self.SIZES, rounds=3,
            )

    def test_work_that_grows_linearly_passes_it(self) -> None:
        _assert_grows_linearly(
            lambda text: text.replace("a", "b"), lambda n: "a" * n, "linear", sizes=self.SIZES
        )

    def test_one_slow_first_measurement_is_measured_again(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TheHub #63042: the first measurement of the 16 KB input is inflated,
        as a burst of contention would. The old helper fails on it; the second
        measurement is clean and passes. The count is two whatever the 4x
        reading was: only the 16x reading decides whether to measure again."""
        real = _best_of_each
        measurements: list[list[float]] = []

        def inflated_first(fn: Callable[[str], str], texts: list[str], *, rounds: int = _ROUNDS):
            times = real(fn, texts, rounds=rounds)
            if not measurements:
                times = [times[0], times[1], times[2] * 100]
            measurements.append(times)
            return times

        monkeypatch.setattr(sys.modules[__name__], "_best_of_each", inflated_first)
        _assert_grows_linearly(
            lambda text: text.replace("a", "b"), lambda n: "a" * n, "linear", sizes=self.SIZES
        )
        assert len(measurements) == 2, "the 16 KB input was measured once more"
        assert len(measurements[1]) == 2

    def test_a_slow_4x_reading_alone_neither_fails_nor_is_measured_again(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TheHub #63042: the 4x reading is advisory. Inflated a hundredfold, as
        no linear run reads, it still passes after one measurement."""
        real = _best_of_each
        measurements: list[list[float]] = []

        def inflated_4x(fn: Callable[[str], str], texts: list[str], *, rounds: int = _ROUNDS):
            times = real(fn, texts, rounds=rounds)
            times = [times[0], times[1] * 100, times[2]]
            measurements.append(times)
            return times

        monkeypatch.setattr(sys.modules[__name__], "_best_of_each", inflated_4x)
        _assert_grows_linearly(
            lambda text: text.replace("a", "b"), lambda n: "a" * n, "linear", sizes=self.SIZES
        )
        assert len(measurements) == 1

    def test_work_over_the_bound_in_both_measurements_still_fails(self) -> None:
        def quadratic(text: str) -> str:
            end = time.perf_counter() + len(text) ** 2 * 1e-9
            while time.perf_counter() < end:
                pass
            return text

        with pytest.raises(AssertionError, match=r"first measurement was over it as well"):
            _assert_grows_linearly(
                quadratic, lambda n: "a" * n, "quadratic", sizes=self.SIZES, rounds=2
            )

    def test_the_collector_is_back_on_afterwards(self) -> None:
        assert gc.isenabled()
        _best_of_each(str.upper, ["a" * 100], rounds=1)
        assert gc.isenabled()


class TestTheKeyValueMaskIsUnchanged:
    @pytest.mark.parametrize("seed", range(8))
    def test_it_masks_what_the_old_pattern_masked(self, seed: int) -> None:
        rng = random.Random(seed)
        for _ in range(1500):
            text = "".join(rng.choice(_FRAGMENTS) for _ in range(rng.randint(1, 14)))

            want = _OLD_KEY_VALUE.sub(ci_why._mask, text)

            assert mask_credentials(text) == want, repr(text)

    @pytest.mark.parametrize(
        ("text", "want"),
        [
            ("HUB_TOKEN=s3cr3t rest", "HUB_TOKEN=[redacted] rest"),
            ("my-api-key: abc def", "my-api-key: [redacted] def"),
            ("x-API_KEY = 'quoted value' z", "x-API_KEY = [redacted] z"),
            ('password="two words" z', "password=[redacted] z"),
            ("passwd:x", "passwd:[redacted]"),
            ("foo=token=y", "foo=token=[redacted]"),
            ("a-b-token=v", "a-b-token=[redacted]"),
            ("tokenization is fine", "tokenization is fine"),
            ("token", "token"),
            ("é_token=v", "é_token=v"),
        ],
    )
    def test_cases_worth_naming(self, text: str, want: str) -> None:
        assert mask_credentials(text) == want


class TestConcourseEvents:
    def test_step_names_cover_the_whole_plan_hooks_included(self) -> None:
        names = step_names(PLAN)

        assert names == {"a1": "source", "a2": "scan", "a3": "upload", "a9": "notify"}

    def test_the_failed_step_and_its_exit_code(self) -> None:
        why = why_from_events(
            step_names(PLAN),
            _stream(
                _finish("a1", 0, "finish-get"),
                _log("a2", "scanning 41 files\n"),
                _finish("a2", 2),
                _log("a9", "posting to slack\n"),
                _finish("a9", 0),
            ),
            url=BUILD_URL,
        )

        assert why.source == "concourse"
        assert why.step == "scan"
        assert why.exit_code == 2
        assert why.messages == ()
        assert why.url == BUILD_URL
        assert why.unavailable is None

    def test_an_error_log_line_is_never_returned(self) -> None:
        """Operator decision on #1037: no build log text leaves this module,
        `::error` lines included, until Concourse redacts secrets. The step
        and exit code are still reported."""
        line = "semgrep exited 2: rule pack missing"
        why = why_from_events(
            step_names(PLAN),
            _stream(
                _log("a2", f"::error::{line}\n::error file=x.py,line=3::second\n"),
                _finish("a2", 2),
            ),
            url=BUILD_URL,
        )

        shown = json.dumps([why.step, why.messages, why.note, why.unavailable])
        assert why.messages == ()
        assert line not in shown
        assert "second" not in shown
        assert why.step == "scan"
        assert why.exit_code == 2

    def test_no_other_log_line_is_ever_returned(self) -> None:
        """Logs here can carry resolved `((var))` values: only `::error`
        lines are author-chosen, so only they may leave this module."""
        leaked = "export HUB_TOKEN_VALUE_THAT_MUST_NOT_SHOW"
        why = why_from_events(
            step_names(PLAN),
            _stream(_log("a2", f"{leaked}\nerror: boom\n"), _finish("a2", 1)),
            url=BUILD_URL,
        )

        shown = json.dumps([why.step, why.messages, why.note, why.unavailable])
        assert leaked not in shown
        assert "boom" not in shown
        assert why.step == "scan"
        assert why.exit_code == 1
        assert why.messages == ()
        assert why.note and "not shown" in why.note

    def test_a_concourse_error_event_is_cleaned(self) -> None:
        token = "ghs_" + "Z" * 36
        why = why_from_events(
            step_names(PLAN),
            _stream(
                _event("error", {"origin": {"id": "a2"}, "message": f"push with {token} refused"})
            ),
            url=BUILD_URL,
        )

        assert why.messages and token not in why.messages[0]
        assert why.messages[0].startswith("push with")

    def test_the_first_failure_is_the_failure_not_a_hook_after_it(self) -> None:
        why = why_from_events(
            step_names(PLAN),
            _stream(_finish("a2", 137), _finish("a9", 1)),
            url=BUILD_URL,
        )

        assert why.step == "scan"
        assert why.exit_code == 137

    def test_a_concourse_error_event_explains_a_step_without_an_exit_code(self) -> None:
        why = why_from_events(
            step_names(PLAN),
            _stream(_event("error", {"origin": {"id": "a3"}, "message": "timeout exceeded"})),
            url=BUILD_URL,
        )

        assert why.step == "upload"
        assert why.exit_code is None
        assert why.messages == ("timeout exceeded",)

    def test_an_image_fetch_is_named_after_its_step(self) -> None:
        why = why_from_events(
            step_names(PLAN), _stream(_finish("a2/image-get", 1, "finish-get")), url=None
        )

        assert why.step == "scan (image-get)"

    def test_a_stream_past_its_cap_is_unavailable_not_wrong(self) -> None:
        noise = _log("a2", "progress\n")
        why = why_from_events(
            step_names(PLAN), _stream(*([noise] * 50), _finish("a2", 1)), url=None, max_lines=40
        )

        assert why.unavailable and "40 lines" in why.unavailable
        assert why.step is None


class FakeResponse:
    def __init__(self, payload: object, status: int = 200, lines: list[str] | None = None):
        self._payload = payload
        self.status = status
        self._lines = lines or []

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise RuntimeError(f"HTTP {self.status}")

    def json(self) -> object:
        return self._payload

    def iter_lines(self):
        yield from self._lines

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class TestConcourseReader:
    def _wire(self, monkeypatch, *, plan: object, events: list[str] | Exception) -> list[str]:
        seen: list[str] = []

        def fake_get(url: str, timeout: float = 0) -> FakeResponse:
            seen.append(url)
            if isinstance(plan, Exception):
                raise plan
            return FakeResponse(plan)

        def fake_stream(method: str, url: str, headers=None, timeout: float = 0):
            seen.append(url)
            if isinstance(events, Exception):
                raise events
            return FakeResponse(None, lines=events)

        monkeypatch.setattr("mykronos.ci_why.httpx2.get", fake_get)
        monkeypatch.setattr("mykronos.ci_why.httpx2.stream", fake_stream)
        return seen

    def test_it_reads_the_plan_and_the_events_of_that_build(self, monkeypatch) -> None:
        seen = self._wire(monkeypatch, plan=PLAN, events=_stream(_finish("a2", 3)))

        why = ConcourseWhyReader("http://concourse:8080").why("1948916", url=BUILD_URL)

        assert why.step == "scan" and why.exit_code == 3
        assert seen == [
            "http://concourse:8080/api/v1/builds/1948916/plan",
            "http://concourse:8080/api/v1/builds/1948916/events",
        ]

    def test_an_unreadable_plan_is_a_reason_unavailable(self, monkeypatch) -> None:
        self._wire(monkeypatch, plan=RuntimeError("connection refused"), events=[])

        why = ConcourseWhyReader("http://concourse:8080").why("12", url=BUILD_URL)

        assert why.unavailable == "Concourse did not return this build's plan"
        assert why.url == BUILD_URL

    def test_unreadable_events_are_a_reason_unavailable(self, monkeypatch) -> None:
        self._wire(monkeypatch, plan=PLAN, events=RuntimeError("401 Unauthorized"))

        why = ConcourseWhyReader("http://concourse:8080").why("12", url=BUILD_URL)

        assert why.unavailable == "Concourse did not return this build's events"

    def test_a_build_id_that_is_not_a_number_is_never_put_in_a_url(self, monkeypatch) -> None:
        seen = self._wire(monkeypatch, plan=PLAN, events=[])

        why = ConcourseWhyReader("http://concourse:8080").why("../teams", url=None)

        assert why.unavailable
        assert seen == []


def _job(conclusion: str, *, steps: tuple[WorkflowStep, ...] = (), job_id: int = 77) -> WorkflowJob:
    return WorkflowJob(
        id=job_id,
        name="demo-and-dast",
        conclusion=conclusion,
        url=f"https://github.com/{REPO}/actions/runs/5/job/{job_id}",
        steps=steps,
    )


DAST_STEPS = (
    WorkflowStep(name="Checkout", conclusion="success", number=1),
    WorkflowStep(name="Run ZAP baseline", conclusion="failure", number=2),
    WorkflowStep(name="Upload", conclusion="skipped", number=3),
)


class TestActionsRun:
    def test_the_dast_spider_annotation_is_the_reason(self) -> None:
        """The case the story was written from."""
        why = why_from_run(
            [_job("success", job_id=1), _job("failure", steps=DAST_STEPS)],
            [
                CheckAnnotation(level="failure", message="spider did not reach 100% within 600s"),
                CheckAnnotation(
                    level="failure", message="Process completed with exit code 1.", path=".github"
                ),
            ],
            run_url=f"https://github.com/{REPO}/actions/runs/5",
        )

        assert why.source == "github"
        assert why.step == "demo-and-dast: Run ZAP baseline"
        assert why.exit_code == 1
        assert why.messages == ("spider did not reach 100% within 600s",)
        assert why.url.endswith("/job/77")

    def test_an_annotation_keeps_its_file_and_line(self) -> None:
        why = why_from_run(
            [_job("failure", steps=DAST_STEPS)],
            [CheckAnnotation(level="failure", message="E501", path="app/x.py", line=12)],
            run_url=None,
        )

        assert why.messages == ("app/x.py:12: E501",)

    def test_only_the_runner_exit_line_means_no_message_and_says_so(self) -> None:
        why = why_from_run(
            [_job("failure", steps=DAST_STEPS)],
            [CheckAnnotation(level="failure", message="Process completed with exit code 2.")],
            run_url=None,
        )

        assert why.exit_code == 2
        assert why.messages == ()
        assert why.note

    def test_a_run_with_no_failed_job_is_unavailable(self) -> None:
        why = why_from_run([_job("success")], [], run_url=None)

        assert why.unavailable


def _github(**repo: Any) -> FakeGitHubClient:
    github = FakeGitHubClient()
    github.add_repo(REPO, **repo)
    return github


class TestGithubWhy:
    async def test_it_reads_the_jobs_then_the_failed_jobs_annotations(self) -> None:
        github = _github(
            run_jobs={5: [_job("failure", steps=DAST_STEPS)]},
            annotations={77: [CheckAnnotation(level="failure", message="spider stalled")]},
        )

        why = await github_why(github, REPO, 5, run_url=None)

        assert why.messages == ("spider stalled",)
        assert ("check_run_annotations", f"{REPO}#77") in github.calls

    async def test_unreadable_annotations_still_name_the_step(self, monkeypatch) -> None:
        github = _github(run_jobs={5: [_job("failure", steps=DAST_STEPS)]})

        async def refuse(*args: object, **kwargs: object) -> list[CheckAnnotation]:
            raise GitHubError("403", status=403)

        monkeypatch.setattr(github, "check_run_annotations", refuse)

        why = await github_why(github, REPO, 5, run_url=None)

        assert why.step == "demo-and-dast: Run ZAP baseline"
        assert why.unavailable is None
        assert why.note == "GitHub did not return this job's annotations."

    async def test_an_unreadable_run_is_a_reason_unavailable(self, monkeypatch) -> None:
        github = _github()

        async def refuse(*args: object, **kwargs: object) -> list[WorkflowJob]:
            raise GitHubError("rate limited", status=403)

        monkeypatch.setattr(github, "workflow_run_jobs", refuse)

        why = await github_why(github, REPO, 5, run_url="https://github.com/x")

        assert why.unavailable == "GitHub did not return this run's jobs"
        assert why.url == "https://github.com/x"


def _failed(name: str, build_id: str | None) -> JobStatus:
    return JobStatus(
        name=name,
        status="failed",
        build_name="7",
        build_url=f"https://ci.example.test/{name}",
        finished_at=datetime(2026, 10, 1, tzinfo=UTC),
        build_id=build_id,
    )


class CountingReader(ConcourseWhyReader):
    def __init__(self, answer: FailureWhy) -> None:
        super().__init__("http://concourse:8080")
        self.answer = answer
        self.calls: list[str] = []

    def why(self, build_id: str, *, url: str | None) -> FailureWhy:
        self.calls.append(build_id)
        return self.answer


class TestExplainFailures:
    async def test_only_failed_jobs_are_explained(self) -> None:
        reader = CountingReader(FailureWhy(source="concourse", step="scan"))
        green = JobStatus("unit", "succeeded", "3", None, None, build_id="9")

        out = await explain_failures(
            REPO,
            [green, _failed("sast", "10")],
            source="concourse",
            cache=WhyCache(),
            concourse=reader,
        )

        assert set(out) == {"sast"}
        assert reader.calls == ["10"]

    async def test_a_build_is_read_once_and_then_served_from_the_cache(self) -> None:
        reader = CountingReader(FailureWhy(source="concourse", step="scan"))
        cache = WhyCache()

        for _ in range(3):
            out = await explain_failures(
                REPO, [_failed("sast", "10")], source="concourse", cache=cache, concourse=reader
            )

        assert reader.calls == ["10"]
        assert out["sast"].step == "scan"

    async def test_a_failed_lookup_is_not_cached(self) -> None:
        reader = CountingReader(FailureWhy(source="concourse", unavailable="down"))
        cache = WhyCache()

        for _ in range(2):
            await explain_failures(
                REPO, [_failed("sast", "10")], source="concourse", cache=cache, concourse=reader
            )

        assert reader.calls == ["10", "10"]

    async def test_the_number_looked_up_per_request_is_capped(self) -> None:
        reader = CountingReader(FailureWhy(source="concourse", step="scan"))
        jobs = [_failed(f"lane-{i}", str(100 + i)) for i in range(MAX_EXPLAINED + 3)]

        out = await explain_failures(
            REPO, jobs, source="concourse", cache=WhyCache(), concourse=reader
        )

        assert len(reader.calls) == MAX_EXPLAINED
        assert len(out) == MAX_EXPLAINED + 3
        assert out[f"lane-{MAX_EXPLAINED}"].unavailable.startswith("not looked up")

    async def test_no_build_id_and_no_reader_are_reasons_not_errors(self) -> None:
        out = await explain_failures(
            REPO,
            [_failed("sast", None), _failed("iac", "4")],
            source="concourse",
            cache=WhyCache(),
            concourse=None,
        )

        assert out["sast"].unavailable and "build id" in out["sast"].unavailable
        assert out["iac"].unavailable and "Concourse" in out["iac"].unavailable

    async def test_github_without_an_installation_is_a_reason(self) -> None:
        out = await explain_failures(
            REPO, [_failed("sast", "5")], source="github", cache=WhyCache(), github=None
        )

        assert out["sast"].source == "github"
        assert out["sast"].unavailable

    def test_the_cache_is_bounded(self) -> None:
        cache = WhyCache(limit=2)
        for i in range(3):
            cache.put(("concourse", REPO, str(i)), FailureWhy(source="concourse", step="s"))

        assert cache.get(("concourse", REPO, "0")) is None
        assert cache.get(("concourse", REPO, "2")) is not None


class TestTheEndpoint:
    def test_a_failing_actions_lane_says_why(self, client, admin_auth, github) -> None:
        from tests.conftest import REPO as ONBOARDED
        from tests.test_onboarding import onboard

        onboard(client, admin_auth, scanned_by="github_actions")
        repo = github.repos[ONBOARDED]
        repo.files[".github/workflows/mykronos-sast.yml"] = "name: sast\n"
        repo.workflow_runs = {
            "mykronos-sast.yml": WorkflowRun(
                workflow_file="mykronos-sast.yml",
                conclusion="failure",
                run_number=12,
                url=f"https://github.com/{ONBOARDED}/actions/runs/5",
                finished_at=datetime(2026, 10, 1, tzinfo=UTC),
                run_id=5,
            )
        }
        repo.run_jobs = {5: [_job("failure", steps=DAST_STEPS)]}
        repo.annotations = {
            77: [
                CheckAnnotation(level="failure", message="spider did not reach 100% within 600s"),
                CheckAnnotation(level="failure", message="Process completed with exit code 1."),
            ]
        }
        portfolio = client.get("/api/dashboard/portfolio", headers=admin_auth).json()
        repo_id = portfolio["repos"][0]["repo_id"]

        page = client.get(f"/api/dashboard/repos/{repo_id}/ci", headers=admin_auth).json()

        jobs = {j["name"]: j for j in page["jobs"]}
        assert page["failing"] == ["sast"]
        assert jobs["sast"]["why"] == {
            "source": "github",
            "step": "demo-and-dast: Run ZAP baseline",
            "exit_code": 1,
            "messages": ["spider did not reach 100% within 600s"],
            "url": f"https://github.com/{REPO}/actions/runs/5/job/77",
            "note": None,
            "unavailable": None,
        }


class TestAHostileJwtRunIsMaskedInMilliseconds:
    """TheHub #62924: `clean` runs on the event loop over up to 64 KB of GitHub
    annotation text. `eyJ` x 21845 took 2.5 s through the JWT shape, which
    began at every `eyJ` of a run and read to the run's end. The bound is
    coarse (a tenth of the old cost) so it holds on a slow runner; the growth
    test above is the one that pins linearity."""

    @pytest.mark.parametrize("unit", ["eyJ", "eyJ-", "eyJ_"])
    def test_64_kb_of_it_through_clean(self, unit: str) -> None:
        text = _repeat(unit, 64 * 1024)

        elapsed = _best_of_each(clean, [text], rounds=3)[0]

        assert elapsed < 0.25, f"{unit!r} x 64 KB took {elapsed * 1000:.0f} ms"


#: The JWT shape as it was before #62924, kept as the reference the rewrite
#: must agree with: what it masks is not changed, only how long it takes.
_OLD_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")


_B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"


def _b64url(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_B64URL) for _ in range(n))


def _a_jwt(rng: random.Random) -> str:
    header = "eyJ" + _b64url(rng, rng.randint(5, 30))
    if rng.random() < 0.8:
        payload = "eyJ" + _b64url(rng, rng.randint(5, 60))
    else:
        payload = _b64url(rng, rng.randint(8, 60))
    return f"{header}.{payload}.{_b64url(rng, rng.randint(8, 80))}"


#: Words and punctuation a JWT is found among: glued to a word, after `=`,
#: `:`, `/`, `?`, `#`, `&`, `;`, in a URL, a header, a cookie, a quoted value,
#: next to another JWT, and next to fragments that nearly are one.
_AROUND = [
    "", " ", "  ", "x", "x_", "id7", "a.b_", "tests/test_a.py::test_one[", "]", "\n", "\t",
    "https://api.example.test/v1/x?access=", "&sig=", "#frag=", "/path/", "Cookie: s=", ";",
    "Authorization: ", "'", '"', "(", ")", ",", ".", "-", "_", "=", ":", "eyJ", "eyJ-", "eyJ.",
    "eyJabc", "eyJabcdefgh.", "eyJabcdefgh.abcdefgh", ".abcdefgh.", "weighs ", "é", "中",
]


class TestTheJwtMaskIsUnchanged:
    @staticmethod
    def _old(text: str) -> str:
        return _OLD_JWT.sub(ci_why._mask, text)

    @staticmethod
    def _new(text: str) -> str:
        return ci_why._JWT.sub(ci_why._mask, text)

    @pytest.mark.parametrize("seed", range(8))
    def test_it_masks_what_the_old_pattern_masked_in_jwt_bearing_text(self, seed: int) -> None:
        rng = random.Random(seed)
        for _ in range(1500):
            parts: list[str] = []
            for _ in range(rng.randint(1, 5)):
                parts.append(rng.choice(_AROUND))
                parts.append(_a_jwt(rng) if rng.random() < 0.7 else rng.choice(_AROUND))
            text = "".join(parts)

            assert self._new(text) == self._old(text), repr(text)

    @pytest.mark.parametrize("seed", range(4))
    def test_it_masks_what_the_old_pattern_masked_in_near_misses(self, seed: int) -> None:
        rng = random.Random(100 + seed)
        for _ in range(3000):
            pieces = _AROUND + ["eyJ", "eyJ", "."]
            text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 16)))

            assert self._new(text) == self._old(text), repr(text)

    @pytest.mark.parametrize(
        "glue", ["", "x", "x_", "7", "_", "-", "_x_", "a.b_", "weighs", "eyJ", "eyJ-"]
    )
    @pytest.mark.parametrize("tail", ["", " end", "]", "&x=1", "/more", ".", ".zzzzzzzz"])
    def test_a_real_shaped_jwt_is_masked_wherever_it_sits(self, glue: str, tail: str) -> None:
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        )
        for text in (
            f"{glue}{jwt}{tail}",
            f"https://x.test/cb?token={glue}{jwt}{tail}",
            f"see {glue}{jwt}{tail}",
        ):
            assert jwt not in mask_credentials(text), text
            assert mask_credentials(text) == self._old_all(text), text
            assert "[redacted]" in mask_credentials(text)

    @staticmethod
    def _old_all(text: str) -> str:
        """`mask_credentials` with the old JWT shape swapped in."""
        shapes = tuple(_OLD_JWT if s is ci_why._JWT else s for s in ci_why._SECRET_SHAPES)
        for shape in shapes:
            text = shape.sub(ci_why._mask, text)
        return text

    def test_a_jwt_after_another_jwt_prefix_in_the_same_word_is_still_masked(self) -> None:
        jwt = "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10

        assert mask_credentials("eyJeyJ" + jwt) == "[redacted]"
        assert mask_credentials("x" * 5000 + jwt) == "x" * 5000 + "[redacted]"
