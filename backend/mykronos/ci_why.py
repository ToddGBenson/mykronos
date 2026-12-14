"""Why a CI job failed, not only that it did (TheHub #60913).

`GET /api/dashboard/repos/{id}/ci` named its failing jobs and stopped there,
so finding out why meant leaving for Concourse or GitHub. For a Demo-and-DAST
failure the answer was a GitHub check annotation ("spider did not reach 100%
within 600s") that Mykronos could have shown. This reads that answer: the
failed step, its exit code if the CI says, the error the job raised, and a
link to the build.

**What is read, and what is not.** `ci.py` and spec 15 §4a say the status
read never reads build logs, because logs carry scanner output and resolved
`((var))` values, and secret redaction is not enabled in this stack's
Concourse. This module keeps the property for everything it *returns*:

- *GitHub Actions*: the run's job list (names, conclusions, step names) and
  the failed job's check-run annotations. An annotation is a message the job
  chose to raise (`::error::`, a problem matcher, the runner's "Process
  completed with exit code N"), not its log. No log is downloaded.
- *Concourse*: the build plan (step names by id) and the build's event
  stream, read only to find which step finished non-zero, its exit status,
  and Concourse's own `error` events. Log events are skipped without their
  text being looked at: no build log line is ever returned, logged or
  cached, `::error` lines included (operator decision on #1037). Showing
  `::error` lines may be revisited once Concourse redacts secrets.

Everything returned passes through `clean`: ANSI escapes stripped, values
shaped like credentials masked, then `logsafe.scrub` for control characters
and length.

**Bounded cost.** A completed build's reason does not change, so it is
cached by build id (`WhyCache`, successes only). Each read has a short
timeout, the Concourse stream stops at a byte and a line cap, and at most
`MAX_EXPLAINED` failing jobs are looked up per request, concurrently.

**The recent record beside it.** A reason says what broke this time; it does
not say whether this is the first red build in weeks or the tenth in a row.
`recent_records` counts how many of the job's last `RECENT_WINDOW` finished
builds failed, from the CI's build list only (Concourse's `/builds`, the
workflow's `/runs`): statuses and ids, never events or logs.

**Degrades, never raises.** Every failure becomes a `FailureWhy` with
`unavailable` saying why, which the page renders as "reason unavailable: ...".
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace

import httpx2

from mykronos.ci import ConcourseClient, JobStatus, concourse_tls, status_from_conclusion
from mykronos.github.client import CheckAnnotation, GitHubClient, WorkflowJob
from mykronos.logsafe import scrub

logger = logging.getLogger(__name__)

#: Failing jobs explained per request. A page with more red than this has a
#: bigger problem than any one reason, and each lookup costs a round trip.
MAX_EXPLAINED = 8
#: Messages kept per failure, and the length of each.
MAX_MESSAGES = 3
MAX_MESSAGE_LENGTH = 300
#: Concourse: per-request timeout, whole-read deadline, and the caps on the
#: event stream. A scanner lane's stream runs to megabytes; the failure is
#: usually near its end, and a reason not found inside these caps is
#: reported as not found rather than chased.
CONCOURSE_TIMEOUT = 3.0
CONCOURSE_DEADLINE = 5.0
MAX_EVENT_BYTES = 2_000_000
MAX_EVENT_LINES = 20_000
#: GitHub: the whole lookup for one run (two requests), on top of each
#: request's own `WHY_TIMEOUT`.
GITHUB_DEADLINE = 8.0

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

#: A JSON Web Token: `eyJ`, then three dot-separated base64url segments. The
#: first form began a match at every `eyJ` and read each one's segment to the
#: end of the run, then backtracked through it: `eyJ` x 21845 (64 KB, the
#: largest GitHub annotation text) took 2.5 s inside `clean`, which the event
#: loop waits for, because the engine holds the GIL for a whole match.
#:
#: The match is anchored at the start of a run of segment characters
#: (`(?<![A-Za-z0-9_\-])`), skips to the first `eyJ` of that run, and takes
#: each segment possessively. Two facts make that lose no match. A segment
#: never holds a dot, so once it has taken the whole run nothing a shorter
#: segment could match would be followed by the dot. And a later `eyJ` in the
#: same run has a segment that is a suffix of the first one's with the same
#: tail, so it cannot match when the first one does not, and when the first
#: one does the match is the one the unanchored pattern found. So no character
#: of a run is read more than twice, however many `eyJ` it holds: the skip
#: reads up to the first `eyJ`, the segment reads from there, and every other
#: position in the run fails the lookbehind at once. What precedes the first
#: `eyJ` in the run is kept, as it was. The test file holds the earlier
#: pattern and compares the two.
_JWT = re.compile(
    r"(?<![A-Za-z0-9_\-])(?P<keep>(?:(?!eyJ)[A-Za-z0-9_\-])*+)"
    r"eyJ[A-Za-z0-9_\-]{8,}+\.[A-Za-z0-9_\-]{8,}+\.[A-Za-z0-9_\-]{8,}+"
)

#: Shapes a credential takes in this estate's output. Masked, not dropped, so
#: a reader sees that something was there.
#:
#: The prefixed token shapes have no `\b` in front (TheHub #62782). `\b` holds
#: only between a word character and a non-word one, and `_` is a word
#: character, so `x_ghp_...` or `id7ghp_...` was not a boundary and the token
#: was shown. Each prefix is distinctive enough to mask wherever it appears;
#: the cost is that a longer word that happens to contain one is masked too,
#: the safe direction for a mask. (Not narrowed to `(?<![a-z])` for `ghs_`,
#: which would stop `weighs_...` being masked: that lookbehind would also let
#: `xghp_<token>` through, and a missed token costs more than a masked word.)
#:
#: The JWT shape is `_JWT`, above.
#:
#: The last shape, a secret-looking name followed by `=` or `:` and a value,
#: is written so that no input makes it backtrack through a long word. Its
#: first form was `\b([A-Za-z0-9_]*(?:token|...)[A-Za-z0-9_]*)` then the
#: separator: on `token` repeated 819 times (4095 bytes, the largest check-run
#: `detail`) it tried the keyword at every repeat and ran each one's suffix to
#: the end of the word, about 74 ms. The regex engine holds the GIL for the
#: whole match, so that stalled the event loop however it was called.
#:
#: Here a lookahead scans the word once for a keyword, and the name is then
#: taken possessively (`*+`): once the whole word is consumed nothing
#: backtracks into it, which loses no match, because a shorter name would be
#: followed by a word character, never by the separator. `api-key` is the one
#: keyword that spans two words (a hyphen is not a word character), so it has
#: its own branch. What it masks is the same as before; the test file holds
#: the earlier pattern and compares the two.
_SECRET_SHAPES = (
    re.compile(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,}"),
    re.compile(r"mka_[A-Za-z0-9_\-]{8,}"),
    re.compile(r"hvs\.[A-Za-z0-9_\-]{16,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{16}\b"),
    re.compile(r"xox[abprs]-[A-Za-z0-9\-]{8,}"),
    _JWT,
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}"),
    re.compile(r"(?i)://[^/\s:@]+:[^/\s@]+@"),
    re.compile(
        r"(?i)\b((?=[A-Za-z0-9_]*?(?:token|secret|password|passwd|api_?key))[A-Za-z0-9_]*+"
        r"|[A-Za-z0-9_]*?api-key[A-Za-z0-9_]*+)"
        r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
    ),
)

_EXIT_CODE = re.compile(r"exit code (\d+)", re.IGNORECASE)
#: The runner's own closing annotation. Its exit code is kept; as a message
#: it repeats what `exit_code` already says.
_RUNNER_EXIT = re.compile(r"^Process completed with exit code \d+\.?$", re.IGNORECASE)


def _mask(match: re.Match[str]) -> str:
    if "keep" in match.re.groupindex:
        return f"{match.group('keep')}[redacted]"
    if match.re.groups >= 3:
        return f"{match.group(1)}{match.group(2)}[redacted]"
    if match.re.groups == 1:
        return f"{match.group(1)} [redacted]"
    if match.group(0).startswith("://"):
        return "://[redacted]@"
    return "[redacted]"


def mask_credentials(text: str) -> str:
    """`text` with every value shaped like a credential masked.

    The masking half of `clean`, for text that keeps its lines and its length
    budget elsewhere: a check run's `detail` (TheHub #62721). It only removes
    characters and adds `[redacted]`, ` `, `://` and `@`, so it never adds a
    control character or a backtick.

    Linear in the length of `text` (TheHub #62782, #62924): it is called on the
    event loop with text a pull request wrote, and a regex match cannot be
    interrupted, so no input may make a shape backtrack or restart at every
    repeat in a run. `SCALING_INPUTS` in `tests/test_ci_why.py` holds hostile
    inputs for the shapes that could do either, and the test beside it fails
    when four times the text costs more than eight times as long. See `_SECRET_SHAPES`.
    """
    for shape in _SECRET_SHAPES:
        text = shape.sub(_mask, text)
    return text


def clean(text: str) -> str:
    """One line of CI output made fit to show: no escapes, no credential
    shapes, no control characters, bounded."""
    text = _ANSI.sub("", text).strip()
    text = mask_credentials(text)
    return scrub(text, max_length=MAX_MESSAGE_LENGTH)


@dataclass(frozen=True)
class FailureWhy:
    """Why one failing job failed, as far as its CI says."""

    source: str  # "concourse" | "github"
    #: The step or task that failed: a Concourse step name, or
    #: "job: step" for Actions.
    step: str | None = None
    exit_code: int | None = None
    #: Concourse's own `error` events, or the failed job's GitHub check
    #: annotations, cleaned. Never build log text.
    messages: tuple[str, ...] = ()
    url: str | None = None
    #: What the reader should know about what is shown, e.g. that the step
    #: raised no error line and its log is not read.
    note: str | None = None
    #: Set when nothing could be read; the page prefixes "reason unavailable".
    unavailable: str | None = None


class WhyCache:
    """Reasons by build, for completed builds whose reason cannot change.

    Successes only, as `ci.StatusCache` does and for its reason: a failed
    lookup is what somebody reloads the page to retry.
    """

    def __init__(self, limit: int = 512) -> None:
        self.limit = limit
        self._entries: OrderedDict[tuple[str, str, str], FailureWhy] = OrderedDict()

    def get(self, key: tuple[str, str, str]) -> FailureWhy | None:
        value = self._entries.get(key)
        if value is not None:
            self._entries.move_to_end(key)
        return value

    def put(self, key: tuple[str, str, str], value: FailureWhy) -> None:
        if value.unavailable is not None:
            return
        self._entries[key] = value
        self._entries.move_to_end(key)
        while len(self._entries) > self.limit:
            self._entries.popitem(last=False)


# --- Concourse ----------------------------------------------------------

_STEP_KINDS = ("task", "get", "put", "check", "set_pipeline", "load_var", "run")


def step_names(plan: object) -> dict[str, str]:
    """Plan id -> step name, for every named step anywhere in a build plan."""
    names: dict[str, str] = {}

    def walk(node: object) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item)
            return
        if not isinstance(node, dict):
            return
        plan_id = node.get("id")
        if isinstance(plan_id, str):
            for kind in _STEP_KINDS:
                body = node.get(kind)
                if isinstance(body, dict) and isinstance(body.get("name"), str):
                    names.setdefault(plan_id, str(body["name"]))
                    break
        for value in node.values():
            walk(value)

    walk(plan)
    return names


def _step_label(origin: str | None, names: dict[str, str]) -> str | None:
    if not origin:
        return None
    if origin in names:
        return names[origin]
    head, _, rest = origin.partition("/")
    if head in names:
        return f"{names[head]} ({rest})" if rest else names[head]
    return None


def why_from_events(
    names: dict[str, str],
    lines: Iterable[str],
    *,
    url: str | None,
    max_bytes: int = MAX_EVENT_BYTES,
    max_lines: int = MAX_EVENT_LINES,
) -> FailureWhy:
    """Read a Concourse build's event stream (SSE lines) for its failure.

    Keeps the first step to finish non-zero, its exit status, and
    Concourse's own `error` events. `log` events are skipped without their
    payload being read: no build log text is returned, `::error` lines
    included (operator decision on #1037, until Concourse redacts secrets).
    """
    failed_origin: str | None = None
    exit_code: int | None = None
    platform_errors: list[tuple[str | None, str]] = []
    read_bytes = 0
    read_lines = 0
    capped = False

    for raw_line in lines:
        read_lines += 1
        read_bytes += len(raw_line)
        if read_lines > max_lines or read_bytes > max_bytes:
            capped = True
            break
        if raw_line.startswith("event:") and raw_line[6:].strip() == "end":
            break
        if not raw_line.startswith("data:"):
            continue
        try:
            event = json.loads(raw_line[5:])
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        kind = event.get("event")
        data = event.get("data")
        if not isinstance(data, dict):
            continue
        origin_raw = data.get("origin")
        origin = (
            str(origin_raw["id"])
            if isinstance(origin_raw, dict) and isinstance(origin_raw.get("id"), str)
            else None
        )

        if kind == "log":
            # Build output: counted against the caps above, never read.
            continue
        if kind in ("finish-task", "finish-get", "finish-put"):
            status = data.get("exit_status")
            if isinstance(status, int) and status != 0 and failed_origin is None:
                failed_origin, exit_code = origin, status
        elif kind == "finish":
            if data.get("succeeded") is False and failed_origin is None:
                failed_origin = origin
        elif kind == "error":
            message = data.get("message")
            if isinstance(message, str) and message.strip():
                platform_errors.append((origin, clean(message)))
        elif kind == "status" and data.get("status") in (
            "succeeded",
            "failed",
            "errored",
            "aborted",
        ):
            break

    if failed_origin is None and platform_errors:
        failed_origin = platform_errors[0][0]

    messages: list[str] = []
    if failed_origin is not None:
        messages.extend(m for o, m in platform_errors if o == failed_origin)
    if not messages:
        messages.extend(m for _o, m in platform_errors)
    messages = list(dict.fromkeys(messages))[:MAX_MESSAGES]

    step = _step_label(failed_origin, names)
    if step is None and failed_origin is None and not messages:
        reason = (
            f"the build's event stream ran past {max_lines} lines or "
            f"{max_bytes // 1_000_000} MB before the failure was found"
            if capped
            else "Concourse's events name no failed step"
        )
        return FailureWhy(source="concourse", url=url, unavailable=reason)

    note = None
    if not messages:
        note = (
            "Build log lines are not shown here (spec 15 §4a); "
            "open the build for the output."
        )
    elif capped:
        note = "Stopped reading the event stream at its size cap."
    return FailureWhy(
        source="concourse",
        step=step,
        exit_code=exit_code,
        messages=tuple(messages),
        url=url,
        note=note,
    )


class ConcourseWhyReader:
    """Reads one Concourse build's plan and events, anonymously.

    The same anonymous access `ConcourseClient` uses: these pipelines'
    jobs are `public: true`, which is what makes a public job's build
    readable without a credential. No new credential is involved.
    """

    def __init__(self, base_url: str, *, ca_cert: str = "") -> None:
        self.base_url = base_url.rstrip("/")
        # MYKRONOS_CONCOURSE_CA_CERT (TheHub #63313), as ConcourseClient.
        self.ca_cert = ca_cert

    def _plan(self, build_id: str) -> object | None:
        try:
            response = httpx2.get(
                f"{self.base_url}/api/v1/builds/{build_id}/plan",
                timeout=CONCOURSE_TIMEOUT,
                **concourse_tls(self.ca_cert),
            )
            response.raise_for_status()
            payload: object = response.json()
            return payload
        except Exception as exc:  # noqa: BLE001 - degrades, never raises
            logger.warning(
                "Concourse plan read for build %s failed: %s", scrub(build_id), scrub(str(exc))
            )
            return None

    def _events(self, build_id: str, deadline: float) -> Iterator[str]:
        with httpx2.stream(
            "GET",
            f"{self.base_url}/api/v1/builds/{build_id}/events",
            headers={"Accept": "text/event-stream"},
            timeout=CONCOURSE_TIMEOUT,
            **concourse_tls(self.ca_cert),
        ) as response:
            response.raise_for_status()
            for line in response.iter_lines():
                if time.monotonic() > deadline:
                    return
                yield line

    def why(self, build_id: str, *, url: str | None) -> FailureWhy:
        if not build_id.isdigit():
            return FailureWhy(
                source="concourse", url=url, unavailable="Concourse gave no build id"
            )
        deadline = time.monotonic() + CONCOURSE_DEADLINE
        plan = self._plan(build_id)
        if plan is None:
            return FailureWhy(
                source="concourse",
                url=url,
                unavailable="Concourse did not return this build's plan",
            )
        names = step_names(plan)
        try:
            return why_from_events(names, self._events(build_id, deadline), url=url)
        except Exception as exc:  # noqa: BLE001 - degrades, never raises
            logger.warning(
                "Concourse events read for build %s failed: %s", scrub(build_id), scrub(str(exc))
            )
            return FailureWhy(
                source="concourse",
                url=url,
                unavailable="Concourse did not return this build's events",
            )


# --- GitHub Actions -----------------------------------------------------

_FAILED_CONCLUSIONS = ("failure", "timed_out", "startup_failure")


def _annotation_text(annotation: CheckAnnotation) -> str:
    message = annotation.message.strip()
    title = annotation.title.strip()
    if title and title not in message:
        message = f"{title}: {message}"
    where = annotation.path if annotation.path and annotation.path != ".github" else ""
    if where and annotation.line:
        where = f"{where}:{annotation.line}"
    return clean(f"{where}: {message}" if where else message)


def failed_job(jobs: list[WorkflowJob]) -> WorkflowJob | None:
    """The job that failed the run: a failure first, else any non-success."""
    failed = [j for j in jobs if j.conclusion in _FAILED_CONCLUSIONS] or [
        j for j in jobs if j.conclusion not in (None, "success", "skipped", "neutral")
    ]
    return failed[0] if failed else None


def why_from_run(
    jobs: list[WorkflowJob],
    annotations: list[CheckAnnotation] | None,
    *,
    run_url: str | None,
) -> FailureWhy:
    """Name the failed job and step of one run, and what it annotated."""
    job = failed_job(jobs)
    if job is None:
        return FailureWhy(
            source="github", url=run_url, unavailable="GitHub lists no failed job in this run"
        )
    step = next((s for s in job.steps if s.conclusion in _FAILED_CONCLUSIONS), None)
    label = f"{job.name}: {step.name}" if step else job.name
    url = job.url or run_url

    if annotations is None:
        return FailureWhy(
            source="github",
            step=label,
            url=url,
            note="GitHub did not return this job's annotations.",
        )

    exit_code: int | None = None
    for annotation in annotations:
        found = _EXIT_CODE.search(annotation.message)
        if found:
            exit_code = int(found.group(1))
            break
    meaningful = [a for a in annotations if not _RUNNER_EXIT.match(a.message.strip())]
    chosen = [a for a in meaningful if a.level == "failure"] or [
        a for a in meaningful if a.level == "warning"
    ]
    messages = tuple(dict.fromkeys(_annotation_text(a) for a in chosen))[:MAX_MESSAGES]
    note = None
    if not messages:
        note = (
            "The job raised no error annotation. Its log is not read here; "
            "open the run for the output."
        )
    return FailureWhy(
        source="github",
        step=label,
        exit_code=exit_code,
        messages=messages,
        url=url,
        note=note,
    )


async def github_why(
    github: GitHubClient, repo_full_name: str, run_id: int, *, run_url: str | None
) -> FailureWhy:
    """Read one failed run's jobs and the failed job's annotations."""

    async def read() -> FailureWhy:
        jobs = await github.workflow_run_jobs(repo_full_name, run_id)
        job = failed_job(jobs)
        if job is None:
            return why_from_run(jobs, [], run_url=run_url)
        try:
            annotations: list[CheckAnnotation] | None = await github.check_run_annotations(
                repo_full_name, job.id, limit=10
            )
        except Exception as exc:  # noqa: BLE001 - the step name is still worth showing
            logger.warning(
                "Annotations read for %s job %s failed: %s",
                scrub(repo_full_name),
                job.id,
                scrub(str(exc)),
            )
            annotations = None
        return why_from_run(jobs, annotations, run_url=run_url)

    try:
        return await asyncio.wait_for(read(), timeout=GITHUB_DEADLINE)
    except Exception as exc:  # noqa: BLE001 - degrades, never raises
        logger.warning(
            "Run jobs read for %s run %s failed: %s",
            scrub(repo_full_name),
            run_id,
            scrub(str(exc) or type(exc).__name__),
        )
        return FailureWhy(
            source="github",
            url=run_url,
            unavailable="GitHub did not return this run's jobs",
        )


# --- One page's worth ---------------------------------------------------


async def explain_failures(
    repo_full_name: str,
    jobs: list[JobStatus],
    *,
    source: str,
    cache: WhyCache,
    concourse: ConcourseWhyReader | None = None,
    github: GitHubClient | None = None,
) -> dict[str, FailureWhy]:
    """A reason for each failed job, keyed by job name.

    `source` is "concourse" or "github". A missing reader is a reason
    unavailable, not an exception.
    """
    failed = [job for job in jobs if job.status == "failed"]
    out: dict[str, FailureWhy] = {}
    pending: list[tuple[JobStatus, tuple[str, str, str]]] = []

    for index, job in enumerate(failed):
        if index >= MAX_EXPLAINED:
            out[job.name] = FailureWhy(
                source=source,
                url=job.build_url,
                unavailable=(
                    f"not looked up: only the first {MAX_EXPLAINED} failing jobs "
                    "are explained per request"
                ),
            )
            continue
        if not job.build_id:
            out[job.name] = FailureWhy(
                source=source,
                url=job.build_url,
                unavailable="the CI reported no build id for this job's last build",
            )
            continue
        key = (source, repo_full_name, job.build_id)
        cached = cache.get(key)
        if cached is not None:
            # The link is re-derived: it depends on configuration, not on the build.
            out[job.name] = replace(cached, url=cached.url or job.build_url)
            continue
        pending.append((job, key))

    async def one(job: JobStatus) -> FailureWhy:
        build_id = job.build_id or ""
        if source == "github":
            if github is None:
                return FailureWhy(
                    source=source,
                    url=job.build_url,
                    unavailable="no GitHub App installation to read this run with",
                )
            if not build_id.isdigit():
                return FailureWhy(
                    source=source, url=job.build_url, unavailable="GitHub gave no run id"
                )
            return await github_why(github, repo_full_name, int(build_id), run_url=job.build_url)
        if concourse is None:
            return FailureWhy(
                source=source,
                url=job.build_url,
                unavailable="no Concourse is configured for this deployment",
            )
        return await asyncio.to_thread(concourse.why, build_id, url=job.build_url)

    results = await asyncio.gather(*(one(job) for job, _key in pending))
    for (job, key), why in zip(pending, results, strict=True):
        cache.put(key, why)
        out[job.name] = why
    return out


# --- The recent record --------------------------------------------------

#: How many of a job's most recent finished builds its record counts.
RECENT_WINDOW = 10

#: Builds asked for per job: more than the window, because a Concourse build
#: list starts with any build still running, and those have no outcome yet.
RECENT_FETCH = RECENT_WINDOW + 5

#: Statuses that are a finished build. `skipped` is not: a skipped Actions
#: run never executed, so it neither passed nor failed.
_FINISHED = frozenset({"succeeded", "failed", "errored", "aborted"})

#: Statuses counted as failed. `errored` is a build that could not complete,
#: which is red on every page that shows it; `aborted` is somebody stopping it.
_RED = frozenset({"failed", "errored"})

#: A workflow file name as GitHub lists it: never a path, never a query.
_WORKFLOW_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml$")


@dataclass(frozen=True)
class RecentRecord:
    """How many of a job's last finished builds failed (TheHub #60913)."""

    #: Builds among the counted ones that failed or errored.
    failed: int = 0
    #: Finished builds counted: `window` or fewer, if the job has fewer.
    of: int = 0
    window: int = RECENT_WINDOW
    #: Set when the build list could not be read; the page prefixes
    #: "recent record unavailable".
    unavailable: str | None = None


def record_from_statuses(statuses: Iterable[str | None]) -> RecentRecord:
    """Count the failures among the newest `RECENT_WINDOW` finished builds.

    `statuses` is newest first, in the platform's status vocabulary.
    """
    finished = [s for s in statuses if s in _FINISHED][:RECENT_WINDOW]
    if not finished:
        return RecentRecord(unavailable="the CI listed no finished build for this job")
    return RecentRecord(failed=sum(1 for s in finished if s in _RED), of=len(finished))


class RecordCache:
    """Records by a job's latest finished build, successes only.

    A record is the window of finished builds ending at the latest one, so it
    cannot change until a newer build finishes, and a newer build is a new
    key. Successes only, for `WhyCache`'s reason.
    """

    def __init__(self, limit: int = 512) -> None:
        self.limit = limit
        self._entries: OrderedDict[tuple[str, str, str, str], RecentRecord] = OrderedDict()

    def get(self, key: tuple[str, str, str, str]) -> RecentRecord | None:
        value = self._entries.get(key)
        if value is not None:
            self._entries.move_to_end(key)
        return value

    def put(self, key: tuple[str, str, str, str], value: RecentRecord) -> None:
        if value.unavailable is not None:
            return
        self._entries[key] = value
        self._entries.move_to_end(key)
        while len(self._entries) > self.limit:
            self._entries.popitem(last=False)


def concourse_record(concourse: ConcourseClient, pipeline: str, job: str) -> RecentRecord:
    """One Concourse job's record, from its build list. Never raises."""
    builds = concourse.job_builds(pipeline, job, limit=RECENT_FETCH)
    if builds is None:
        return RecentRecord(unavailable="Concourse did not return this job's builds")
    return record_from_statuses(
        str(b["status"]) if isinstance(b.get("status"), str) else None for b in builds
    )


async def github_record(
    github: GitHubClient, repo_full_name: str, workflow_file: str
) -> RecentRecord:
    """One workflow's record, from its completed runs. Never raises."""
    try:
        runs = await asyncio.wait_for(
            github.workflow_runs(repo_full_name, workflow_file, limit=RECENT_WINDOW),
            timeout=GITHUB_DEADLINE,
        )
    except Exception as exc:  # noqa: BLE001 - degrades, never raises
        logger.warning(
            "Runs read for %s %s failed: %s",
            scrub(repo_full_name),
            scrub(workflow_file),
            scrub(str(exc) or type(exc).__name__),
        )
        return RecentRecord(unavailable="GitHub did not return this workflow's runs")
    return record_from_statuses(status_from_conclusion(run.conclusion) for run in runs)


async def recent_records(
    repo_full_name: str,
    jobs: list[JobStatus],
    *,
    source: str,
    cache: RecordCache,
    pipeline: str | None = None,
    concourse: ConcourseClient | None = None,
    github: GitHubClient | None = None,
) -> dict[str, RecentRecord]:
    """A recent record for each failed job, keyed by job name.

    Bounded as `explain_failures` is: at most `MAX_EXPLAINED` lookups per
    request, concurrently, each cached by the job's latest build.
    """
    failed = [job for job in jobs if job.status == "failed"]
    out: dict[str, RecentRecord] = {}
    pending: list[tuple[JobStatus, tuple[str, str, str, str]]] = []

    for index, job in enumerate(failed):
        if index >= MAX_EXPLAINED:
            out[job.name] = RecentRecord(
                unavailable=(
                    f"not looked up: only the first {MAX_EXPLAINED} failing jobs "
                    "are counted per request"
                )
            )
            continue
        key = (source, repo_full_name, job.name, job.build_id or job.build_name or "")
        cached = cache.get(key) if key[3] else None
        if cached is not None:
            out[job.name] = cached
            continue
        pending.append((job, key))

    async def one(job: JobStatus) -> RecentRecord:
        if source == "github":
            if github is None:
                return RecentRecord(
                    unavailable="no GitHub App installation to read this workflow with"
                )
            if not _WORKFLOW_FILE.match(job.workflow_file):
                return RecentRecord(unavailable="GitHub gave no workflow file for this lane")
            return await github_record(github, repo_full_name, job.workflow_file)
        if concourse is None or not concourse.configured:
            return RecentRecord(unavailable="no Concourse is configured for this deployment")
        if not pipeline:
            return RecentRecord(unavailable="Concourse named no pipeline for this job")
        return await asyncio.to_thread(concourse_record, concourse, pipeline, job.name)

    results = await asyncio.gather(*(one(job) for job, _key in pending))
    for (job, key), record in zip(pending, results, strict=True):
        if key[3]:
            cache.put(key, record)
        out[job.name] = record
    return out
