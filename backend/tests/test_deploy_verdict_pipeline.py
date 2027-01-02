"""The pipeline end of the stored deploy verdict (TheHub #62424, FD-4 of epic 61328).

`deploy.ps1 -Fast` trusts two kinds of line, and only from the steps named here:

- publish-backend and publish-frontend print, from their `kaniko` step, the
  one line `pushed <registry>/mykronos-<image>:<sha> at sha256:<64 hex>`: the
  digest kaniko itself wrote to `--digest-file` after the push;
- promote, which runs only after `oracle-gate` passed, prints from its
  `deploy-verdict` step one DEPLOY VERDICT block naming the commit and the
  digest the registry holds for each image.

`DeployVerdict.ps1` deploys a digest only when the two agree. Each task's
script runs here as the pipeline holds it, under bash with the executor and
crane replaced by stubs, so the producer is tested by its output, and the last
class hands that output to the real reader.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / "deploy" / "concourse" / "pipelines" / "mykronos.yml"
READER = ROOT / "deploy" / "mykronos" / "DeployVerdict.ps1"
EXECUTOR = "/kaniko/executor"
CRANE = "/ko-app/crane"
SHA = "a" * 40
BACK = "sha256:" + "b" * 64
FRONT = "sha256:" + "f" * 64
RULE = "=" * 50
PUSHED = re.compile(
    r"^pushed (\S+)/mykronos-(backend|frontend):([0-9a-f]{40}) at (sha256:[0-9a-f]{64})$", re.M,
)
BLOCK = re.compile(rf"^{RULE}\nDEPLOY VERDICT: ([^\n]*)\n{RULE}$", re.M)
# Kaniko builds into its own container's root, and a multi-stage build takes
# /busybox with it (TheHub #62515): after the executor only builtins are safe.
NOT_A_BUILTIN = re.compile(r"(?<![\w-])(cat|tr|grep|sed|awk|cut|head|tail|wc|od|xxd)(?![\w-])")

KANIKO_STUB = """#!/bin/sh
echo "kaniko stub $*"
out=
while [ $# -gt 0 ]; do
  case "$1" in
    --digest-file) out=$2; shift ;;
    --digest-file=*) out=${1#--digest-file=} ;;
  esac
  shift
done
if [ -n "$out" ] && [ -n "$STUB_DIGEST" ]; then printf '%s' "$STUB_DIGEST" > "$out"; fi
exit "${STUB_RC:-0}"
"""

CRANE_STUB = """#!/bin/sh
echo "crane stub $*" >&2
[ "${STUB_RC:-0}" -eq 0 ] || exit "$STUB_RC"
case "$*" in
  "digest --insecure "*/mykronos-backend:*) printf '%s\\n' "$STUB_BACK" ;;
  "digest --insecure "*/mykronos-frontend:*) printf '%s\\n' "$STUB_FRONT" ;;
  "tag "*) ;;
  *) echo "unexpected crane call: $*" >&2; exit 9 ;;
esac
"""


def _doc() -> dict[str, Any]:
    doc: dict[str, Any] = yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))
    return doc


def _job(name: str) -> dict[str, Any]:
    return next(j for j in _doc()["jobs"] if j["name"] == name)


def _step(job: str, task: str) -> tuple[list[dict[str, Any]], int]:
    plan: list[dict[str, Any]] = _job(job)["plan"]
    return plan, next(n for n, s in enumerate(plan) if s.get("task") == task)


def _script(job: str, task: str) -> str:
    plan, i = _step(job, task)
    return str(plan[i]["config"]["run"]["args"][-1])


def _bash() -> str:
    sh = shutil.which("bash")
    if sh is None:
        pytest.skip("no bash on this host")
    return sh


def run_kaniko(tmp_path: Path, job: str, *, digest: str, rc: int = 0) -> tuple[int, str]:
    stub = tmp_path / "executor"
    stub.write_text(KANIKO_STUB, encoding="utf-8")
    (tmp_path / "meta").mkdir(exist_ok=True)
    (tmp_path / "meta" / "sha").write_text(SHA, encoding="utf-8")
    (tmp_path / "built").mkdir(exist_ok=True)
    (tmp_path / "push").mkdir(exist_ok=True)
    script = _script(job, "kaniko")
    assert EXECUTOR in script
    out = subprocess.run(
        [_bash(), "-ec", script.replace(EXECUTOR, f"sh '{stub.as_posix()}'")],
        cwd=tmp_path,
        env={"REGISTRY": "registry.invalid", "PATH": "/usr/bin:/bin",
             "STUB_DIGEST": digest, "STUB_RC": str(rc)},
        capture_output=True, text=True, timeout=60, check=False,
    )
    return out.returncode, out.stdout + out.stderr


def run_verdict(tmp_path: Path, *, back: str = BACK, front: str = FRONT, rc: int = 0,
                sha: str = SHA) -> tuple[int, str, str]:
    stub = tmp_path / "crane"
    stub.write_text(CRANE_STUB, encoding="utf-8")
    (tmp_path / "meta").mkdir(exist_ok=True)
    (tmp_path / "meta" / "sha").write_text(sha, encoding="utf-8")
    script = _script("promote", "deploy-verdict")
    assert CRANE in script
    out = subprocess.run(
        [_bash(), "-ec", script.replace(CRANE, f"sh '{stub.as_posix()}'")],
        cwd=tmp_path,
        env={"REGISTRY": "registry.invalid", "PATH": "/usr/bin:/bin",
             "STUB_BACK": back, "STUB_FRONT": front, "STUB_RC": str(rc)},
        capture_output=True, text=True, timeout=60, check=False,
    )
    return out.returncode, out.stdout, out.stderr


@pytest.mark.parametrize(("job", "image", "digest"), [
    ("publish-backend", "backend", BACK), ("publish-frontend", "frontend", FRONT)])
class TestEveryImageSaysWhatItPushed:
    def test_kaniko_writes_its_digest_to_a_file(self, job: str, image: str, digest: str) -> None:
        assert "--digest-file meta/digest" in _script(job, "kaniko")

    def test_the_build_prints_the_digest_once(
        self, tmp_path: Path, job: str, image: str, digest: str,
    ) -> None:
        rc, out = run_kaniko(tmp_path, job, digest=digest)

        assert rc == 0, out
        assert PUSHED.findall(out) == [("registry.invalid", image, SHA, digest)], out

    @pytest.mark.parametrize("bad", [
        "", "sha256:", "sha256:" + "B" * 64, "sha256:" + "b" * 63, "b" * 64,
        "sha256:" + "b" * 64 + "0",
    ])
    def test_a_digest_that_is_not_one_fails_the_build_by_name(
        self, tmp_path: Path, job: str, image: str, digest: str, bad: str,
    ) -> None:
        rc, out = run_kaniko(tmp_path, job, digest=bad)

        assert rc != 0, out
        assert "not sha256:<64 hex>" in out and "#62424" in out, out
        assert not PUSHED.findall(out), out

    def test_after_the_executor_only_builtins_run(self, job: str, image: str, digest: str) -> None:
        tail = _script(job, "kaniko").split(EXECUTOR, 1)[1]
        code = "\n".join(line.split("#", 1)[0] for line in tail.splitlines())
        assert not NOT_A_BUILTIN.findall(code), (
            f"{job}/kaniko calls {NOT_A_BUILTIN.findall(code)} after the executor; a "
            "multi-stage build removes /busybox, so the digest would read empty (TheHub #62515)"
        )


class TestAFrontendKilledForMemoryPushedNothing:
    def test_it_prints_no_digest(self, tmp_path: Path) -> None:
        rc, out = run_kaniko(tmp_path, "publish-frontend", digest=FRONT, rc=137)

        assert rc == 0, out
        assert not PUSHED.findall(out), out
        assert not (tmp_path / "built" / "verdict").exists()


class TestPromotePrintsTheVerdict:
    def test_deploy_verdict_runs_after_the_tags_move(self) -> None:
        plan, i = _step("promote", "deploy-verdict")
        _, tags = _step("promote", "promote-tags")
        assert i > tags
        task = plan[i]
        assert "timeout" in task, "PS-7: every task is capped"
        assert "attempts" not in task, "a verdict step is never retried"
        assert task["config"]["params"]["REGISTRY"] == "((registry))"
        assert {x["name"] for x in task["config"]["inputs"]} == {"meta"}, (
            "the verdict step reads no source: nothing the commit wrote can print the block"
        )

    def test_promote_still_runs_only_after_oracle_gate(self) -> None:
        gets = [s for s in _job("promote")["plan"] if s.get("get") == "source"]
        assert [g.get("passed") for g in gets] == [["oracle-gate"]]

    def test_it_prints_one_block_naming_the_commit_and_both_digests(self, tmp_path: Path) -> None:
        rc, out, err = run_verdict(tmp_path)

        assert rc == 0, out + err
        blocks = BLOCK.findall(out)
        assert len(blocks) == 1, out
        assert json.loads(blocks[0]) == {"schema": 1, "repo": "ToddGBenson/mykronos", "sha": SHA,
                                         "backend": BACK, "frontend": FRONT, "verdict": "green"}

    @pytest.mark.parametrize(("change", "why"), [
        ({"rc": 1}, "crane"),
        ({"back": ""}, "not sha256:<64 hex>"),
        ({"front": "latest"}, "not sha256:<64 hex>"),
        ({"back": "sha256:" + "b" * 63}, "not sha256:<64 hex>"),
        ({"sha": "abc"}, "not a 40-character commit"),
    ])
    def test_no_block_when_a_digest_cannot_be_named(
        self, tmp_path: Path, change: dict[str, Any], why: str,
    ) -> None:
        rc, out, err = run_verdict(tmp_path, **change)

        assert rc != 0, out + err
        assert not BLOCK.findall(out), out
        assert why in out + err


class TestTheReaderReadsWhatThePipelinePrints:
    """The producer's own output, handed to the consumer: the step and job
    names, the pushed line and the block are one contract, held here."""

    def test_the_reader_names_the_jobs_and_steps_the_pipeline_has(self) -> None:
        text = READER.read_text(encoding="utf-8")
        names = dict(re.findall(r"^\$script:(DeployVerdict\w+) = '([^']*)'", text, re.M))
        assert names["DeployVerdictPipeline"] == "mykronos"
        assert PIPELINE.stem == names["DeployVerdictPipeline"]
        _step(names["DeployVerdictJob"], names["DeployVerdictStep"])
        for job in names["DeployVerdictPublishJobs"].split(","):
            _step(job, names["DeployVerdictPushStep"])
        # Review B2: the verdict's age is the judgement's, read from the
        # builds of the job promote's `source` passed.
        judge_job = names["DeployVerdictJudgeJob"]
        gets = [s for s in _job(names["DeployVerdictJob"])["plan"] if s.get("get") == "source"]
        assert [g.get("passed") for g in gets] == [[judge_job]]
        judged = [s for s in _job(judge_job)["plan"] if s.get("get") == "source"]
        assert len(judged) == 1, "the judgement takes the commit's source: input_to lists it"

    def test_the_real_reader_calls_the_printed_output_clean(self, tmp_path: Path) -> None:
        if shutil.which("pwsh") is None:
            pytest.skip("pwsh is not on PATH")
        logs = {}
        for job, digest in (("publish-backend", BACK), ("publish-frontend", FRONT)):
            work = tmp_path / job
            work.mkdir()
            rc, out = run_kaniko(work, job, digest=digest)
            assert rc == 0, out
            logs[job] = out
        work = tmp_path / "promote"
        work.mkdir()
        rc, out, err = run_verdict(work)
        assert rc == 0, out + err
        logs["promote"] = out
        fixture = tmp_path / "logs.json"
        fixture.write_text(json.dumps(logs), encoding="utf-8")
        program = f"""
. '{READER}'
$logs = Get-Content -Raw '{fixture}' | ConvertFrom-Json
function New-Ev([string]$Origin, [string]$Text) {{
  $o = @{{ id = $Origin; source = 'stdout' }}
  $e = @{{ data = @{{ time = 1; origin = $o; payload = $Text }}; event = 'log' }}
  return "event: event`ndata: $(ConvertTo-Json $e -Compress -Depth 6)`n"
}}
function New-B([int]$Id, [string]$Job, [double]$Ended) {{
  [pscustomobject]@{{ id = $Id; name = "$Id"; job_name = $Job; status = 'succeeded';
    end_time = $Ended }}
}}
function New-P([string]$Id, [string]$Step) {{
  $t = [pscustomobject]@{{ id = $Id; task = [pscustomobject]@{{ name = $Step }} }}
  [pscustomobject]@{{ plan = [pscustomobject]@{{ id = 'r'; do = @($t) }} }}
}}
$now = [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$builds = @(
  (New-B 1 'publish-backend' ($now - 900)), (New-B 2 'publish-frontend' ($now - 800)),
  (New-B 3 'oracle-gate' ($now - 120)), (New-B 4 'promote' ($now - 60))
)
$plans = @{{
  1 = (New-P 'k1' 'kaniko'); 2 = (New-P 'k2' 'kaniko'); 4 = (New-P 'v4' 'deploy-verdict')
}}
$events = @{{
  1 = (New-Ev 'k1' $logs.'publish-backend') + "event: end`n"
  2 = (New-Ev 'k2' $logs.'publish-frontend') + "event: end`n"
  4 = (New-Ev 'v4' $logs.promote) + "event: end`n"
}}
$v = Get-DeployVerdictClassification -Sha '{SHA}' -Builds $builds `
  -PlanOf {{ param($b) $plans[[int]$b.id] }} `
  -EventsOf {{ param($b) $events[[int]$b.id] }} -NowEpoch $now
"$($v.State)|$($v.Kind)|$($v.Backend)|$($v.Frontend)"
"""
        res = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", program],
                             capture_output=True, text=True, encoding="utf-8", timeout=120)
        said = res.stdout + res.stderr
        assert res.returncode == 0, said
        assert res.stdout.strip().splitlines()[-1] == f"clean|green|{BACK}|{FRONT}", said
