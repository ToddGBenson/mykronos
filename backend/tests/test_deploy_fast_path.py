"""deploy.ps1 -Fast: a stored verdict for the digest, no wait, a 15-minute
watch and an automatic switch-back (TheHub #62424, FD-4 of epic 61328).

Acceptance criteria this file carries:

1. With a stored green verdict the swap starts at once: nothing waits for the
   risk gate, the images are pulled by the digests the verdict names, and the
   run prints how long it took to reach the swap.
2. A missing verdict, or one for another digest, refuses with production
   unchanged: no pull, no re-tag, no compose, and the ratchet is not asked.
3. A breach during the watch switches back to the images that ran before.

The whole of `deploy.ps1` runs here, as test_deploy_ratchet_ps1.py runs it:
copied into a scratch tree with `docker`, `Invoke-RestMethod`,
`Invoke-WebRequest` and `Start-Sleep` shadowed. Concourse is the one seam that
is a file: the tree's `ConcourseRead.ps1` is replaced by a stand-in that
serves a fixture world, so the real reader (`DeployVerdict.ps1`) classifies
it. The `docker` stand-in keeps the state a real host would: which image
`:latest` points at, what `compose up` therefore runs, and every call made.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
HERE = ROOT / "deploy" / "mykronos"
SHA = "fcdfff150ad0ad8dd16d43be60b70a04982fab3c"
RUNNING = "0e9a8886" + "0" * 32
BACK = "sha256:" + "b" * 64
FRONT = "sha256:" + "f" * 64
HAND = "sha256:" + "e" * 64
PREV_BACK = "sha256:" + "1" * 64
PREV_FRONT = "sha256:" + "2" * 64
# [TheHub #63054] The local image ids (config digests) the by-digest pulls
# resolve to: what a container's `.Image` reads, unlike the manifest digests.
NEW_BACK_ID = "sha256:" + "c" * 64
NEW_FRONT_ID = "sha256:" + "d" * 64
HAND_ID = "sha256:" + "9" * 64
OTHER = "362d21d0" + "a" * 32
RULE = "=" * 50
API = "/api/v1/teams/main/pipelines/mykronos/resources/source/versions"
# [TheHub #63477] The caller-only file of the stack-deploy target, as an
# operator writes it: the viewer token and the key that signs the ledger.
VIEWER = "viewer-for-tests"
LEDGER_KEY = "5a" * 32
CALLER = f"MYKRONOS_VIEWER_TOKEN={VIEWER}\nMYKRONOS_LEDGER_KEY={LEDGER_KEY}\n"

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh is not on PATH")


def ratchet(allow: bool, *codes: str) -> dict[str, Any]:
    return {
        "repo_full_name": "ToddGBenson/mykronos", "commit_sha": SHA, "deployed_sha": RUNNING,
        "verdict": "allow" if allow else "refuse", "allow": allow,
        "reasons": [{"code": c, "message": f"because {c}"} for c in codes],
        "candidate_score": 40.0, "baseline_score": 41.0, "tolerance": 0.5, "accepted_creep": 0,
        "no_go_threshold": 70.0, "policy_version": "1.19", "direction": "forward",
        "range_commits": [SHA], "introduced": {}, "fixed": {}, "introduced_blocking_ids": [],
        "candidate_decision": {"decision_id": "dec-1"}, "latch": {"latched": False},
    }


ALLOW = ratchet(True, "not_raised")


def events(*logs: tuple[str, str]) -> str:
    lines = ['data: {"data":{"status":"started","time":1},"event":"status","version":"1.0"}']
    for origin, text in logs:
        ev = {"data": {"time": 1, "origin": {"id": origin, "source": "stdout"}, "payload": text},
              "event": "log", "version": "5.1"}
        lines += ["event: event", "data: " + json.dumps(ev), ""]
    return "\n".join(lines + ["event: end", "data: ", ""])


def plan(prefix: str, *steps: str) -> dict[str, Any]:
    return {"schema": "exec.v2", "plan": {"id": f"{prefix}-root", "do": [
        {"id": f"{prefix}-{s}", "task": {"name": s}} for s in steps]}}


def block(**change: Any) -> str:
    b: dict[str, Any] = {"schema": 1, "repo": "ToddGBenson/mykronos", "sha": SHA,
                         "backend": BACK, "frontend": FRONT, "verdict": "green"}
    b.update(change)
    return f"{RULE}\nDEPLOY VERDICT: {json.dumps(b, separators=(',', ':'))}\n{RULE}\n"


def world(
    *, promote: bool = True, backend_pushed: str = BACK, verdict_block: str | None = None,
    down: bool = False, judged_ago: float = 120, oracle_after: str | None = None,
    promote_rerun: bool = False,
) -> dict[str, Any]:
    """What Concourse would answer about SHA: the two publish builds whose
    kaniko steps pushed the digests, the oracle-gate build that judged the
    commit `judged_ago` seconds ago, and the green promote that followed it.

    `oracle_after` adds a newer oracle-gate build, with that status, after
    promote. `promote_rerun` re-runs promote a minute ago, on the same
    judgement."""
    now = time.time()

    def build(
        id_: int, name: str, job: str, ended: float, status: str = "succeeded",
    ) -> dict[str, Any]:
        return {"id": id_, "name": name, "job_name": job, "status": status, "end_time": ended}

    judged = now - judged_ago
    builds = [
        build(10, "312", "publish-backend", judged - 1680),
        build(11, "315", "publish-frontend", judged - 1580),
        build(20, "297", "oracle-gate", judged),
    ]
    if promote:
        builds.append(build(30, "228", "promote", judged + 60))
    if oracle_after is not None:
        builds.append(build(40, "298", "oracle-gate", now - 30, status=oracle_after))
    if promote_rerun:
        builds.append(build(50, "229", "promote", now - 60))
    the_block = verdict_block if verdict_block is not None else block()
    pushed = "pushed 192.0.2.14:5000/mykronos-{} at {}\n"
    return {
        "down": down,
        "json": {
            f"{API}?filter=ref:{SHA}": [{"id": 7, "version": {"ref": SHA}}],
            f"{API}/7/input_to": builds,
            "/api/v1/builds/10/plan": plan("pb", "resolve-sha", "kaniko"),
            "/api/v1/builds/11/plan": plan("pf", "resolve-sha", "kaniko"),
            "/api/v1/builds/30/plan": plan("pr", "resolve-sha", "promote-tags", "deploy-verdict"),
            "/api/v1/builds/50/plan": plan("pr2", "resolve-sha", "promote-tags", "deploy-verdict"),
        },
        "events": {
            "/api/v1/builds/10/events": events(
                ("pb-kaniko", pushed.format(f"backend:{SHA}", backend_pushed))),
            "/api/v1/builds/11/events": events(
                ("pf-kaniko", pushed.format(f"frontend:{SHA}", FRONT))),
            "/api/v1/builds/30/events": events(
                ("pr-promote-tags", "Promoting\n"), ("pr-deploy-verdict", the_block)),
            "/api/v1/builds/50/events": events(
                ("pr2-promote-tags", "Promoting\n"), ("pr2-deploy-verdict", the_block)),
        },
    }


STUB_CONCOURSE = r"""
# Test stand-in for ConcourseRead.ps1: serves the fixture world, records reads.
$script:ConcourseReadBase = 'http://127.0.0.1:8080'
$script:StubWorld = Get-Content -Raw -LiteralPath '{world}' | ConvertFrom-Json
$script:StubDown = 'No connection could be made because the target machine actively refused it.'
function Read-ConcourseJson {
    param([string]$Path, [int]$TimeoutSec = 30)
    Add-Content -LiteralPath '{reads}' -Value $Path
    if ($script:StubWorld.down) { throw $script:StubDown }
    $hit = $script:StubWorld.json.PSObject.Properties[$Path]
    if (-not $hit) { throw "404 Not Found: $Path" }
    return $hit.Value
}
function Read-ConcourseEvents {
    param([string]$Path, [int]$TimeoutSec = 30)
    Add-Content -LiteralPath '{reads}' -Value $Path
    if ($script:StubWorld.down) { throw $script:StubDown }
    $hit = $script:StubWorld.events.PSObject.Properties[$Path]
    if (-not $hit) { throw "404 Not Found: $Path" }
    return [string]$hit.Value
}
"""


def deploy(
    tmp_path: Path, w: dict[str, Any], *extra: str, fast: bool = True, start: bool = True,
    answers: list[Any] | None = None, tag: str = SHA, pulled_stamp: str = SHA,
    breach_at: int = 0, fail_health: bool = False, healthz_down: bool = False,
    no_way_back: bool = False, access_lines: list[str] | None = None,
    sleep_throws: bool = False, frontend_lags: bool = False,
    frontend_stays_new: bool = False, registry: str | None = "localhost:5000",
    running_image: str = NEW_BACK_ID, image_unreadable_after_swap: bool = False,
    pulled_id_unreadable: bool = False, superseded_at: int = 0, tag_throws: bool = False,
    tag_moved: bool = False, ledger_lines: list[dict[str, Any]] | None = None,
    stack: dict[str, Any] | None = None, platform_url: str | None = None,
    registry_setting: str | None = None,
    caller: str | None = CALLER, watch: bool = False, live_run: str | None = None,
    by_hand: str | None = None, prelude: str = "", person: bool = False,
    stdin: str | None = None,
) -> dict[str, Any]:
    """Run deploy.ps1 in a scratch tree. Returns exit, output, ledger, the
    docker calls, the Concourse reads and the ratchet URLs asked.

    `breach_at` makes the watch's Nth sample of the NEW backend unhealthy.
    `fail_health` keeps the new backend unhealthy from the start.
    `healthz_down` makes the host's GET /healthz fail while the new sha runs.
    `sleep_throws` makes the watch itself throw a few samples in.
    `frontend_lags` keeps the frontend container on the previous image.
    `frontend_stays_new` keeps the frontend on the NEW image once the swap
    ran: a switch-back that brings the backend back alone.
    `running_image` is the image id the backend container runs once the swap
    ran (TheHub #63054); `image_unreadable_after_swap` makes it unreadable.
    `pulled_id_unreadable` makes the pulled images' ids unreadable.
    `superseded_at` puts another sha in the backend at the watch's Nth sample.
    `tag_throws` makes the first re-tag throw: an error outside the swap.
    `tag_moved` [TheHub #62970]: the registry's `mykronos-backend:<sha>` was
    pushed again after publish, so a pull BY TAG gets an image stamped OTHER;
    by digest, BACK is still SHA. `ledger_lines` are written to the ledger
    before the run (a restore needs the deploy it rolls back).
    `stack` [TheHub #63477] makes the operator config's target the stack host:
    the world StackDeployStub.ps1 answers `ssh` from (see that file). Without
    it the config is a file that does not exist, so the target is local and
    the host's own operator config is never read.
    `registry_setting` [TheHub #63474] is the operator file's `Registry`;
    the run reads a scratch operator file, never the operator's own.
    `caller` [TheHub #63477] is what the caller-only file of the stack-deploy
    target holds; None configures no such file. On that target there is no
    backend/.env at all, and every docker call fails: neither is there.
    `watch` runs Watch-AutoDeploy.ps1 (a dry run) in the same tree instead.
    `live_run` runs it Live. The text is the deploy.ps1 the watcher starts: a
    stand-in for what a run leaves behind, so nothing real can be deployed.
    Memory is plenty, there are no quiet hours, and the Hub is a file:
    `hub` in the answer is every POST, and a GET lists the incidents opened.
    `by_hand` [TheHub #63619] runs Deploy-ByHand.ps1 with these arguments
    instead, and exits as it does. `prelude` is PowerShell run before the
    script, after every stand-in. `person` makes the scratch copy's one test
    for a person say yes: the prompts are a stand-in's. `stdin` is piped into
    a session that is NOT started with -NonInteractive.
    """
    tree = tmp_path / "tree"
    mk = tree / "deploy" / "mykronos"
    mk.mkdir(parents=True, exist_ok=True)
    (tree / "backend").mkdir(exist_ok=True)
    for name in ("deploy.ps1", "DeployLock.ps1", "DeployVerdict.ps1", "DeployWatch.ps1",
                 "StackDeployClient.ps1", "AutoDeploy.ps1", "Watch-AutoDeploy.ps1",
                 "Deploy-ByHand.ps1"):
        shutil.copy(HERE / name, mk / name)
    shutil.copy(HERE.parent / "OperatorEndpoint.ps1", tree / "deploy" / "OperatorEndpoint.ps1")
    if person:
        client = (mk / "StackDeployClient.ps1").read_text(encoding="utf-8")
        assert client.count("[Console]::IsInputRedirected") == 1
        (mk / "StackDeployClient.ps1").write_text(
            client.replace("[Console]::IsInputRedirected", "$false"), encoding="utf-8")
    operator_config = tmp_path / "endpoints.psd1"
    operator_config.unlink(missing_ok=True)
    config: list[str] = []
    if registry_setting is not None:
        config.append(f"    Registry = '{registry_setting}'")
    stack_state = tmp_path / "stack-world.json"
    if stack is not None:
        stub = tmp_path / "StackDeployStub.ps1"
        shutil.copy(HERE / "tests" / "StackDeployStub.ps1", stub)
        stack_state.write_text(json.dumps(stack), encoding="utf-8")
        config += [f"    MykronosDeployTarget = '{stack.get('target', 'stack-deploy')}'",
                   f"    MykronosStackDeployAlias = '{stack['alias']}'",
                   f"    MykronosStackDeploySsh = '{stub}'"]
        if caller is not None:
            caller_file = tmp_path / "caller.env"
            caller_file.write_text(caller, encoding="utf-8")
            config.append(f"    MykronosStackDeployCallerFile = '{caller_file}'")
    if config:
        operator_config.write_text("\n".join(["@{", *config, "}", ""]), encoding="utf-8")
    world_path = tmp_path / "world.json"
    world_path.write_text(json.dumps(w), encoding="utf-8")
    reads = tmp_path / "reads.txt"
    reads.unlink(missing_ok=True)
    (mk / "ConcourseRead.ps1").write_text(
        STUB_CONCOURSE.replace("{world}", str(world_path)).replace("{reads}", str(reads)),
        encoding="utf-8",
    )
    env_file = tree / "backend" / ".env"
    env_file.unlink(missing_ok=True)
    if stack is None:
        env_file.write_text("MYKRONOS_VIEWER_TOKEN=t\n", encoding="utf-8")
    ledger_file = mk / "deploy-risk-log.jsonl"
    ledger_file.unlink(missing_ok=True)
    if ledger_lines:
        ledger_file.write_text(
            "".join(json.dumps(e) + "\n" for e in ledger_lines), encoding="utf-8")
    answers_path = tmp_path / "answers.json"
    answers_path.write_text(json.dumps(answers or [ALLOW]), encoding="utf-8")
    access_path = tmp_path / "access.json"
    access_path.write_text(json.dumps(access_lines or []), encoding="utf-8")
    calls = tmp_path / "docker-calls.txt"
    calls.unlink(missing_ok=True)
    asked = tmp_path / "asked.txt"
    asked.unlink(missing_ok=True)
    asked_how = tmp_path / "asked-how.txt"
    asked_how.unlink(missing_ok=True)
    notes = tmp_path / "release-notes.txt"
    notes.unlink(missing_ok=True)
    args = " ".join(f"'{a}'" if " " in a else a for a in extra)
    flags = ("-Fast " if fast else "") + ("" if start else "-NoStart ")
    flags += f"-Registry {registry} " if registry else ""
    flags += f"-PlatformUrl {platform_url} " if platform_url else ""
    run = f"'{mk / 'deploy.ps1'}' -Tag {tag} {flags}{args}"
    if by_hand is not None:
        run = f"'{mk / 'Deploy-ByHand.ps1'}' {by_hand}"
    if watch:
        run = (f"'{mk / 'Watch-AutoDeploy.ps1'}' -Mode DryRun -StateDir '{tmp_path / 'watch'}' "
               f"-HubTokenFile '{tmp_path / 'none'}' -TheHubLockDir '{tmp_path / 'none'}'")
    hub = tmp_path / "hub.jsonl"
    if live_run is not None:
        (mk / "deploy.ps1").write_text(live_run, encoding="utf-8")
        auto = (mk / "AutoDeploy.ps1").read_text(encoding="utf-8")
        assert auto.count("[int]$QuietStartHour = 22,") == 1
        (mk / "AutoDeploy.ps1").write_text(
            auto.replace("[int]$QuietStartHour = 22,", "[int]$QuietStartHour = 7,"),
            encoding="utf-8")
        hub_token = tmp_path / "hub.token"
        hub_token.write_text("hub-for-tests", encoding="utf-8")
        run = (f"'{mk / 'Watch-AutoDeploy.ps1'}' -Mode Live -StateDir '{tmp_path / 'watch'}' "
               f"-HubUrl 'http://127.0.0.1:9' -HubTokenFile '{hub_token}' "
               f"-TheHubLockDir '{tmp_path / 'none'}'")
    decisions = tmp_path / "watch" / "decisions.jsonl"
    decisions.unlink(missing_ok=True)
    web = tmp_path / "web.txt"
    web.unlink(missing_ok=True)
    ps_bool = {True: "$true", False: "$false"}
    program = f"""
$env:MYKRONOS_DEPLOY_LOCK_DIR = '{tmp_path / "deploy.lock"}'
$env:MYKRONOS_OPERATOR_CONFIG = '{operator_config}'
$env:STACK_DEPLOY_STUB_STATE = '{stack_state}'
$global:Answers = @(Get-Content -Raw '{answers_path}' | ConvertFrom-Json)
$global:Asked = 0
$global:Access = @(Get-Content -Raw '{access_path}' | ConvertFrom-Json)
$global:Current = '{RUNNING}'
$global:Next = '{RUNNING}'
$global:Samples = 0
$global:Composes = 0
function Invoke-RestMethod {{
  param([string]$Uri, [string]$Method, $Headers, $Body, $ContentType, $TimeoutSec)
  if ($Uri -like 'http://127.0.0.1:9/*') {{
    # The Hub, for a Live watcher: what was posted, and what is still open.
    $kept = @()
    if (Test-Path '{hub}') {{
      $kept = @(Get-Content '{hub}' | ForEach-Object {{ $_ | ConvertFrom-Json }})
    }}
    if ($Method -eq 'GET') {{
      return @($kept | Where-Object {{ $_.path -like '*/api/incidents' }} | ForEach-Object {{
        [pscustomobject]@{{ id = 1; source_ref = $_.body.source_ref; status = 'open' }} }})
    }}
    $body = [Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json
    $line = @{{ path = $Uri; body = $body }} | ConvertTo-Json -Compress -Depth 9
    Add-Content -Path '{hub}' -Value $line
    return [pscustomobject]@{{ id = 1 }}
  }}
  if ($Uri -like '*/api/releases') {{
    # #1236's Invoke-ReleaseNote, once merged, posts here instead of the stub below.
    $made = $Body | ConvertFrom-Json
    Add-Content -Path '{notes}' -Value "$($made.sha) $($made.previous_sha)"
    return [pscustomobject]@{{ pull_requests = @() }}
  }}
  if ($Uri -notlike '*deploy-gate*') {{ return [pscustomobject]@{{ found = $false }} }}
  Add-Content -Path '{asked}' -Value $Uri
  $how = $(if ($Method) {{ $Method }} else {{ 'Get' }})
  Add-Content -Path '{asked_how}' -Value "$how $($Headers.Authorization)"
  $i = [Math]::Min($global:Asked, $global:Answers.Count - 1)
  $global:Asked++
  return $global:Answers[$i]
}}
if ({ps_bool[live_run is not None]}) {{
  function Get-CimInstance {{ return [pscustomobject]@{{ FreePhysicalMemory = 8000000 }} }}
}}
function Invoke-WebRequest {{
  param([string]$Uri, [switch]$UseBasicParsing, $TimeoutSec, $Method, $Headers)
  Add-Content -Path '{web}' -Value $Uri
  if ({ps_bool[healthz_down]} -and $global:Current -eq '{SHA}') {{
    throw 'The operation has timed out.'
  }}
  return [pscustomobject]@{{ StatusCode = 200 }}
}}
function Invoke-ReleaseNote {{
  # Stands in for #1236's function until it merges: the fast path calls it
  # when it exists, and deploy.ps1's own definition then shadows this one.
  param([string]$Sha, [string]$PreviousSha, $Answer)
  Add-Content -Path '{notes}' -Value "$Sha $PreviousSha"
}}
function docker {{
  $a = $args -join ' '
  Add-Content -Path '{calls}' -Value $a
  $global:LASTEXITCODE = 0
  if ({ps_bool[stack is not None]}) {{ $global:LASTEXITCODE = 1; return }}
  # TheHub #63054: a container's .Image is the image id of what compose ran.
  if ($a -like 'inspect -f {{{{.Image}}}} mykronos-backend') {{
    if ({ps_bool[no_way_back]}) {{ $global:LASTEXITCODE = 1; return }}
    if ($global:Current -eq '{RUNNING}') {{ return '{PREV_BACK}' }}
    if ({ps_bool[image_unreadable_after_swap]}) {{ $global:LASTEXITCODE = 1; return }}
    return '{running_image}'
  }}
  if ($a -like 'inspect -f {{{{.Image}}}} mykronos-frontend') {{
    if ({ps_bool[no_way_back]}) {{ $global:LASTEXITCODE = 1; return }}
    if ({ps_bool[frontend_stays_new]} -and $global:Composes -ge 1) {{ return '{NEW_FRONT_ID}' }}
    if ($global:Current -eq '{RUNNING}') {{ return '{PREV_FRONT}' }}
    return '{NEW_FRONT_ID}'
  }}
  if ($a -like 'image inspect -f {{{{.Id}}}} *') {{
    if ({ps_bool[pulled_id_unreadable]}) {{ $global:LASTEXITCODE = 1; return }}
    if ($a -like '*mykronos-backend@*') {{ return '{NEW_BACK_ID}' }}
    return '{NEW_FRONT_ID}'
  }}
  if ($a -like 'image inspect *') {{
    return @('PATH=/usr/bin', 'MYKRONOS_BUILD_SHA={pulled_stamp}')
  }}
  if ({ps_bool[tag_throws]} -and $a -like 'tag *') {{ throw 'simulated: docker tag failed' }}
  if ($a -like 'tag * mykronos-backend:latest') {{
    # TheHub #62970: `:latest` then runs what its source holds. A digest holds
    # what was pushed at it; a tag, whatever was pushed under it LAST.
    if ($args[1] -like '*@{BACK}') {{ $global:Next = '{SHA}' }}
    elseif ($args[1] -like '*@{HAND}') {{ $global:Next = '{OTHER}' }}
    elseif ($args[1] -like '*@sha256:*') {{ $global:Next = '{tag}' }}
    elseif ($args[1] -eq '{PREV_BACK}') {{ $global:Next = '{RUNNING}' }}
    elseif ($args[1] -like '*/mykronos-backend:*') {{
      $byTag = "$($args[1])".Split(':')[-1]
      $global:Next = $(if ({ps_bool[tag_moved]}) {{ '{OTHER}' }} else {{ $byTag }})
    }}
    return
  }}
  if ($a -like 'compose *up -d*') {{
    $global:Current = $global:Next; $global:Samples = 0; $global:Composes++; return
  }}
  if ($a -like 'inspect -f *RestartCount*') {{
    $health = 'healthy'
    if ($global:Current -eq '{SHA}') {{
      $global:Samples++
      if ({breach_at} -gt 0 -and $global:Samples -ge {breach_at}) {{ $health = 'unhealthy' }}
      if ({superseded_at} -gt 0 -and $global:Samples -ge {superseded_at}) {{
        $global:Current = '{OTHER}'
      }}
    }}
    return "running|$health|0|false"
  }}
  if ($a -like '*Health.Status*') {{
    if ({ps_bool[fail_health]} -and $global:Current -eq '{SHA}') {{ return 'unhealthy' }}
    return 'healthy'
  }}
  if ($a -like '*State.Status*') {{ return 'running' }}
  if ({ps_bool[frontend_lags]} -and $a -like 'inspect *Config.Env* mykronos-frontend') {{
    return 'MYKRONOS_BUILD_SHA={RUNNING}'
  }}
  if ({ps_bool[frontend_stays_new]} -and $global:Composes -ge 1 -and
      $a -like 'inspect *Config.Env* mykronos-frontend') {{
    return 'MYKRONOS_BUILD_SHA={SHA}'
  }}
  if ($a -like 'inspect *Config.Env*') {{ return "MYKRONOS_BUILD_SHA=$global:Current" }}
  if ($a -like 'logs *') {{ return $global:Access }}
  # TheHub #62920: a running backend answers the downgrade check's printenv.
  if ($a -eq 'exec mykronos-backend printenv MYKRONOS_BUILD_SHA') {{ return $global:Current }}
  if ($a -like 'exec *') {{ return 'briefing' }}
}}
# TheHub #62920: the downgrade check's two git questions, answered as a
# forward deploy (each sha is a commit; only the -Tag has the other as an
# ancestor). Every other git call fails, as before.
function git {{
  $joined = $args -join ' '
  if ($joined -like '*ls-remote origin refs/heads/main') {{
    $global:LASTEXITCODE = 0; return "{SHA}`trefs/heads/main"
  }}
  if ($joined -match 'rev-parse --verify --quiet ([0-9a-f]+)\\^\\{{commit\\}}') {{
    $global:LASTEXITCODE = 0; return $Matches[1].PadRight(40, '0')
  }}
  if ($joined -match 'merge-base --is-ancestor (\\S+) (\\S+)') {{
    $isTag = ($Matches[2] -eq '{tag}'.PadRight(40, '0'))
    $global:LASTEXITCODE = $(if ($isTag) {{ 0 }} else {{ 1 }}); return
  }}
  $global:LASTEXITCODE = 1
}}
function Start-Sleep {{
  if ({ps_bool[sleep_throws]} -and $global:Current -eq '{SHA}' -and $global:Samples -ge 4) {{
    throw 'simulated: the watch itself failed'
  }}
}}
{prelude}
try {{
  & {run} *>&1 |
    ForEach-Object {{ "$_" }}
  "EXIT-STAMP $global:Current"
  if ({ps_bool[by_hand is not None]}) {{ exit $LASTEXITCODE }}
  exit 0
}} catch {{
  "THROWN: $($_.Exception.Message)"
  "EXIT-STAMP $global:Current"
  exit 3
}}
"""
    out = subprocess.run(
        ["pwsh", "-NoProfile", *(["-NonInteractive"] if stdin is None else []),
         "-Command", program],
        capture_output=True, text=True, encoding="utf-8", timeout=240, input=stdin,
    )
    ledger_path = mk / "deploy-risk-log.jsonl"
    ledger_text = ledger_path.read_text(encoding="utf-8") if ledger_path.is_file() else ""
    ledger = [json.loads(line) for line in ledger_text.splitlines() if line.strip()]

    def lines(p: Path) -> list[str]:
        return p.read_text(encoding="utf-8").splitlines() if p.exists() else []

    output = out.stdout + out.stderr
    stamp = [ln.split(" ", 1)[1] for ln in output.splitlines() if ln.startswith("EXIT-STAMP ")]
    return {
        "code": out.returncode, "output": output, "ledger": ledger, "docker": lines(calls),
        "reads": lines(reads), "asked": lines(asked), "notes": lines(notes),
        "running_after": stamp[-1] if stamp else None, "web": lines(web),
        "asked_how": lines(asked_how), "decisions": [json.loads(x) for x in lines(decisions)],
        "hub": [json.loads(x) for x in lines(hub)],
        "stack": (json.loads(stack_state.read_text(encoding="utf-8-sig"))
                  if stack is not None else None),
    }


def moved(docker_calls: list[str]) -> list[str]:
    """The calls that change the host: a pull, a re-tag, compose, a start."""
    return [c for c in docker_calls if c.split(" ", 1)[0] in {"pull", "tag", "compose", "start"}]


class TestTheWaitingPathReadsThePublishRecord:
    def test_without_fast_it_reads_the_publish_builds_not_the_verdict(self, tmp_path: Path) -> None:
        """[TheHub #62970] It used to pull `:<sha>` by tag and read nothing.
        Now it reads what publish-backend and publish-frontend recorded, and
        pulls those digests; promote's verdict is still -Fast's alone."""
        r = deploy(tmp_path, world(), fast=False, start=False)

        assert r["code"] == 0, r["output"]
        assert "/api/v1/builds/10/events" in r["reads"]
        assert "/api/v1/builds/11/events" in r["reads"]
        assert not [x for x in r["reads"] if "/builds/30/" in x], "promote's verdict is not read"
        assert [c for c in r["docker"] if c.startswith("pull ")] == [
            f"pull localhost:5000/mykronos-backend@{BACK}",
            f"pull localhost:5000/mykronos-frontend@{FRONT}",
        ]


class TestAMissingOrOtherVerdictChangesNothing:
    """Acceptance criterion 2."""

    @pytest.mark.parametrize(
        ("w", "kind"),
        [
            (world(promote=False), "missing"),
            (world(backend_pushed=HAND), "not-built-by-ci"),
            (world(verdict_block=block(backend=HAND)), "not-built-by-ci"),
            (world(verdict_block=block(sha="11c9b4a4" + "b" * 32)), "inconsistent"),
            (world(verdict_block="no block at all\n"), "missing"),
            (world(down=True), "unreadable"),
            # Review B2: the age and the green are the judgement's, not promote's.
            (world(oracle_after="failed"), "not-judged"),
            (world(judged_ago=25 * 3600, promote_rerun=True), "stale"),
        ],
        ids=["no-promote", "publish-pushed-another-digest", "verdict-names-another-digest",
             "verdict-for-another-commit", "no-block", "concourse-down",
             "judgement-went-red-after-promote", "promote-rerun-on-a-day-old-judgement"],
    )
    def test_it_refuses_before_anything_moves(
        self, tmp_path: Path, w: dict[str, Any], kind: str,
    ) -> None:
        r = deploy(tmp_path, w)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=digest_unverified" in r["output"]
        assert kind in r["output"]
        assert moved(r["docker"]) == [], r["docker"]
        assert r["asked"] == [], "the ratchet is not asked about a digest nothing vouched for"
        assert r["running_after"] == RUNNING
        refused = [e for e in r["ledger"] if e.get("event") == "refused"]
        assert [(e["kind"], e["verdict_kind"]) for e in refused] == [("digest_unverified", kind)]
        assert not [e for e in r["ledger"] if e.get("event") == "deploying"]

    def test_a_short_tag_is_refused_with_fast(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), tag=SHA[:12])

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert "40-character" in r["output"]
        assert r["reads"] == [] and moved(r["docker"]) == []

    def test_fast_and_restore_do_not_combine(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), "-Restore")

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=usage" in r["output"]
        assert moved(r["docker"]) == []

    def test_no_way_back_refuses_before_the_pull(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), no_way_back=True)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=no_way_back" in r["output"]
        assert moved(r["docker"]) == []
        assert r["running_after"] == RUNNING

    def test_a_pulled_image_that_is_not_the_commit_is_never_tagged(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), pulled_stamp="11c9b4a4" + "b" * 32)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=image_mismatch" in r["output"]
        assert [c.split(" ", 1)[0] for c in moved(r["docker"])] == ["pull", "pull"]
        assert r["running_after"] == RUNNING

    def test_the_ratchet_still_decides_and_is_not_waited_for(self, tmp_path: Path) -> None:
        """D-183 stands: a refusal stops it, and -GateWaitMinutes is not a wait here."""
        no_decision = ratchet(False, "no_decision")
        r = deploy(tmp_path, world(), "-GateWaitMinutes", "45", answers=[no_decision, ALLOW])

        assert r["code"] == 3, r["output"]
        assert len(r["asked"]) == 1, r["asked"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=risk_not_judged" in r["output"]
        assert moved(r["docker"]) == []


class TestAGreenVerdictSwapsAtOnceAndWatches:
    """Acceptance criterion 1, and the watch that follows it."""

    def test_it_pulls_the_digests_swaps_and_holds_the_watch(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world())

        assert r["code"] == 0, r["output"]
        out = r["output"]
        assert f"pull localhost:5000/mykronos-backend@{BACK}" in r["docker"]
        assert f"pull localhost:5000/mykronos-frontend@{FRONT}" in r["docker"]
        assert not any(c.startswith("pull ") and "@sha256:" not in c for c in r["docker"])
        pulled = f"localhost:5000/mykronos-backend@{BACK}"
        assert f"tag {pulled} mykronos-backend:latest" in r["docker"]
        # The watcher's rollback-supply check finds the running sha's images by tag.
        assert f"tag {pulled} localhost:5000/mykronos-backend:{SHA}" in r["docker"]
        assert f"tag {PREV_BACK} mykronos-backend:switch-back" in r["docker"]
        assert len([c for c in r["docker"] if c.startswith("compose")]) == 1
        assert len(r["asked"]) == 1
        assert "Deploy verdict: green" in out
        assert "DEPLOY-TIMING to_swap_s=" in out
        to_swap = int(out.split("DEPLOY-TIMING to_swap_s=", 1)[1].split()[0])
        assert 0 <= to_swap < 120
        assert "WATCH HELD" in out
        assert r["running_after"] == SHA
        assert r["notes"] == [f"{SHA} {RUNNING}"], "the release notes run on the success path"
        assert out.index("WATCH HELD") < out.index("No MYKRONOS_DEPLOY_RECORDER")
        deploying = [e for e in r["ledger"] if e.get("event") == "deploying"]
        assert len(deploying) == 1
        assert deploying[0]["path"] == "fast"
        assert (deploying[0]["backend_digest"], deploying[0]["frontend_digest"]) == (BACK, FRONT)
        assert [e["event"] for e in r["ledger"]][-1] == "confirmed"

    def test_it_watches_sixty_samples(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world())

        samples = [c for c in r["docker"] if "RestartCount" in c and c.endswith("mykronos-backend")]
        assert len(samples) == 61, len(samples)   # the baseline, then 60, 15 s apart

    def test_without_a_registry_it_pulls_from_the_one_the_verdict_names(
        self, tmp_path: Path,
    ) -> None:
        """The digests are the LAN registry's; GHCR's builds have others."""
        r = deploy(tmp_path, world(), start=False, registry=None)

        assert r["code"] == 0, r["output"]
        assert f"pull localhost:5000/mykronos-backend@{BACK}" in r["docker"]
        assert not any("ghcr.io" in c for c in r["docker"])

    def test_without_a_registry_it_pulls_from_the_operators_registry_setting(
        self, tmp_path: Path,
    ) -> None:
        """[TheHub #63474] G9b: after runbook step 2 the images are in another
        host's registry; -Fast takes it from the operator's one setting."""
        r = deploy(tmp_path, world(), start=False, registry=None,
                   registry_setting="registry.example.test")

        assert r["code"] == 0, r["output"]
        assert [c for c in r["docker"] if c.startswith("pull ")] == [
            f"pull registry.example.test/mykronos-backend@{BACK}",
            f"pull registry.example.test/mykronos-frontend@{FRONT}",
        ]

    def test_an_unfit_registry_setting_refuses_before_anything_moves(self, tmp_path: Path) -> None:
        """A scheme, a credential or a path is not a registry; the value is
        never printed (it might carry a credential)."""
        r = deploy(tmp_path, world(), start=False, registry=None,
                   registry_setting="https://ci:s3cret@registry.example.test")

        assert "DEPLOY-PRE-MOVE-REFUSAL kind=registry_setting" in r["output"], r["output"]
        assert moved(r["docker"]) == []
        assert "s3cret" not in r["output"]

    def test_no_start_pulls_by_digest_and_changes_nothing_running(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), start=False)

        assert r["code"] == 0, r["output"]
        assert f"pull localhost:5000/mykronos-backend@{BACK}" in r["docker"]
        assert not [c for c in r["docker"] if c.startswith("compose")]
        assert r["running_after"] == RUNNING


class TestABreachSwitchesBack:
    """Acceptance criterion 3."""

    def test_a_breach_in_the_watch_puts_the_previous_images_back(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), breach_at=5)

        assert r["code"] == 3, r["output"]
        out = r["output"]
        assert "SWITCHED BACK" in out
        assert "unhealthy" in out
        back = r["docker"].index(f"tag {PREV_BACK} mykronos-backend:latest")
        assert r["docker"].index(f"tag {PREV_FRONT} mykronos-frontend:latest") > 0
        composes = [i for i, c in enumerate(r["docker"]) if c.startswith("compose")]
        assert len(composes) == 2 and composes[0] < back < composes[1]
        assert r["running_after"] == RUNNING
        assert r["notes"] == [], "no release notes for a deploy that was switched back"
        assert "No MYKRONOS_DEPLOY_RECORDER" not in out
        switch = [e for e in r["ledger"] if e.get("event") == "switch_back"]
        assert len(switch) == 1
        assert switch[0]["reason"] == "unhealthy"
        assert switch[0]["restored"] == RUNNING and switch[0]["ok"] is True
        assert not [c for c in r["docker"] if c.startswith("pull") and "@" not in c]

    def test_a_backend_that_never_becomes_healthy_switches_back(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), fail_health=True)

        assert r["code"] == 3, r["output"]
        assert "SWITCHED BACK" in r["output"]
        assert [e["reason"] for e in r["ledger"] if e.get("event") == "switch_back"] == ["health"]
        assert r["running_after"] == RUNNING

    def test_a_failed_smoke_switches_back_before_the_watch(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), healthz_down=True)

        assert r["code"] == 3, r["output"]
        assert [e["reason"] for e in r["ledger"] if e.get("event") == "switch_back"] == ["smoke"]
        assert not [c for c in r["docker"] if "RestartCount" in c]
        assert r["running_after"] == RUNNING

    def test_a_frontend_still_on_the_old_image_switches_back(self, tmp_path: Path) -> None:
        """Both containers must run the commit: a half swap is not a deploy."""
        r = deploy(tmp_path, world(), frontend_lags=True)

        assert r["code"] == 3, r["output"]
        switch = [e for e in r["ledger"] if e.get("event") == "switch_back"]
        assert [e["reason"] for e in switch] == ["stamp"]
        assert "frontend" in switch[0]["detail"]
        assert not [c for c in r["docker"] if "RestartCount" in c]

    def test_a_frontend_left_on_the_new_image_is_a_failed_switch_back(
        self, tmp_path: Path,
    ) -> None:
        """Review B3: the way back confirms both containers, as the way in
        does. A backend back on the previous sha beside a frontend still on
        the new one is not SWITCHED BACK."""
        r = deploy(tmp_path, world(), breach_at=5, frontend_stays_new=True)

        assert r["code"] == 3, r["output"]
        out = r["output"]
        assert "SWITCH-BACK FAILED" in out
        assert "SWITCHED BACK" not in out
        switch = [e for e in r["ledger"] if e.get("event") == "switch_back"]
        assert [(e["reason"], e["ok"]) for e in switch] == [("unhealthy", False)]
        assert "mykronos-frontend" in switch[0]["result"]
        assert r["notes"] == []

    def test_an_error_after_the_swap_switches_back(self, tmp_path: Path) -> None:
        """A throw is not a watch that held: it switches back like a breach."""
        r = deploy(tmp_path, world(), sleep_throws=True)

        assert r["code"] == 3, r["output"]
        switch = [e for e in r["ledger"] if e.get("event") == "switch_back"]
        assert [(e["reason"], e["ok"]) for e in switch] == [("error", True)]
        assert "simulated" in switch[0]["detail"]
        assert r["running_after"] == RUNNING
        assert r["notes"] == []

    def test_a_5xx_burst_in_the_watch_switches_back(self, tmp_path: Path) -> None:
        line = 'INFO:     1.2.3.4:5 - "GET /api/{} HTTP/1.1" {}'
        lines = [line.format(f"x{i}", "500 Internal Server Error") for i in range(6)]
        lines += [line.format(f"y{i}", "200 OK") for i in range(20)]
        r = deploy(tmp_path, world(), access_lines=lines)

        assert r["code"] == 3, r["output"]
        reasons = [e["reason"] for e in r["ledger"] if e.get("event") == "switch_back"]
        assert reasons == ["error_rate"]
        assert r["running_after"] == RUNNING


def result_lines(output: str) -> list[dict[str, Any]]:
    """Every DEPLOY-RESULT line the run printed, parsed (TheHub #63054)."""
    return [json.loads(ln.split(" ", 1)[1]) for ln in output.splitlines()
            if ln.startswith("DEPLOY-RESULT ")]


class TestTheRunningContainersAreTheVerdictsImages:
    """TheHub #63054 AC1 (N1): after the swap and before the smoke, each
    container's `.Image` is the id of the image pulled by its verdict digest."""

    def test_a_container_on_another_image_switches_back_before_the_smoke(
        self, tmp_path: Path,
    ) -> None:
        r = deploy(tmp_path, world(), running_image=HAND_ID)

        assert r["code"] == 3, r["output"]
        switch = [e for e in r["ledger"] if e.get("event") == "switch_back"]
        assert [(e["reason"], e["ok"]) for e in switch] == [("digest", True)]
        assert "mykronos-backend" in switch[0]["detail"] and HAND_ID in switch[0]["detail"]
        assert not [c for c in r["docker"] if "RestartCount" in c], "no watch after a digest breach"
        assert r["running_after"] == RUNNING

    def test_an_image_id_that_cannot_be_read_switches_back(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), image_unreadable_after_swap=True)

        assert r["code"] == 3, r["output"]
        switch = [e for e in r["ledger"] if e.get("event") == "switch_back"]
        assert [e["reason"] for e in switch] == ["digest"]
        assert "could not be read" in switch[0]["detail"]

    def test_a_pulled_image_whose_id_cannot_be_read_is_never_tagged(
        self, tmp_path: Path,
    ) -> None:
        r = deploy(tmp_path, world(), pulled_id_unreadable=True)

        assert r["code"] == 3, r["output"]
        assert "DEPLOY-PRE-MOVE-REFUSAL kind=image_mismatch" in r["output"]
        assert [c.split(" ", 1)[0] for c in moved(r["docker"])] == ["pull", "pull"]
        assert r["running_after"] == RUNNING

    def test_the_check_reads_the_image_ids_not_the_manifest_digests(
        self, tmp_path: Path,
    ) -> None:
        r = deploy(tmp_path, world())

        assert r["code"] == 0, r["output"]
        read_id = "image inspect -f {{.Id}} localhost:5000/"
        assert f"{read_id}mykronos-backend@{BACK}" in r["docker"]
        assert f"{read_id}mykronos-frontend@{FRONT}" in r["docker"]
        out = r["output"]
        assert out.index("run the images the verdict digests name") < out.index(
            "Confirmed by stamp and smoke")


class TestOneDeployResultLine:
    """TheHub #63054 AC2 (N5): exactly one DEPLOY-RESULT line on every exit."""

    @pytest.mark.parametrize(
        ("kw", "outcome", "running", "back_ok", "kind"),
        [
            ({}, "held", SHA, None, None),
            ({"start": False}, "staged", RUNNING, None, None),
            ({"no_way_back": True}, "refused", RUNNING, None, "no_way_back"),
            ({"tag": SHA[:12]}, "refused", RUNNING, None, "usage"),
            ({"breach_at": 5}, "switched_back", RUNNING, True, "unhealthy"),
            ({"running_image": HAND_ID}, "switched_back", RUNNING, True, "digest"),
            ({"breach_at": 5, "frontend_stays_new": True}, "switch_back_failed", RUNNING, False,
             "unhealthy"),
            ({"superseded_at": 3}, "superseded", OTHER, None, None),
            ({"tag_throws": True}, "error", RUNNING, None, None),
        ],
        ids=["held", "staged", "refused-no-way-back", "refused-usage", "switched-back",
             "switched-back-digest", "switch-back-failed", "superseded", "error"],
    )
    def test_every_exit_prints_exactly_one(
        self, tmp_path: Path, kw: dict[str, Any], outcome: str, running: str,
        back_ok: bool | None, kind: str | None,
    ) -> None:
        r = deploy(tmp_path, world(), **kw)

        results = result_lines(r["output"])
        assert len(results) == 1, r["output"]
        got = results[0]
        assert got["outcome"] == outcome
        assert got["running_sha"] == running
        assert "frontend_sha" in got
        assert got["switch_back_ok"] is back_ok
        assert got["kind"] == kind
        assert (r["code"] == 0) == (outcome in ("held", "staged")), r["output"]

    def test_without_fast_there_is_no_result_line(self, tmp_path: Path) -> None:
        r = deploy(tmp_path, world(), fast=False, start=False)

        assert r["code"] == 0, r["output"]
        assert result_lines(r["output"]) == []


def test_way_back_is_read_under_the_lock() -> None:
    """TheHub #63054 AC3 (N6): what the fast path switches back to, and the sha
    the deploying line records as replaced, are read once the deploy lock is
    held. Read before it, a deploy that shipped during the gate's wait would be
    the one this run's switch-back forgets."""
    code = "\n".join(
        ln for ln in (HERE / "deploy.ps1").read_text(encoding="utf-8").splitlines()
        if not ln.lstrip().startswith("#")
    )
    lock = code.index("$deployLock = Enter-MykronosDeployLock")
    assert lock < code.index("$previousSha = Get-RunningBuildSha")
    assert lock < code.index("Get-SwitchBackImage")
    assert lock < code.index("$previousFrontendSha = Get-ContainerStamp")
