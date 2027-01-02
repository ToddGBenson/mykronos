#Requires -Version 7.0
<#
.SYNOPSIS
    MyKronos deploys itself after promote (TheHub #61610). One tick of the
    "MyKronos Auto Deploy" scheduled task (Register-AutoDeploy.ps1).

.DESCRIPTION
    Every ten minutes:

      1. Reads, without changing anything: the newest succeeded build of
         Concourse mykronos/promote and its input sha (anonymous), main's
         head (git ls-remote), the sha the running backend reports and
         whether its images can be pulled back (the rollback supply), the
         deploy ratchet's answer, the deploy lock and TheHub's, Vault's
         seal, MemAvailable in the Docker VM, free memory on Windows, the
         clock, and the attempts memo. For a sha that would replace what
         runs, and unless -NoFast, also what deploy.ps1 -Fast reads before
         it moves anything (TheHub #62774), by its own readers: the verdict
         promote stored for the sha (DeployVerdict.ps1) and the running
         image ids it keeps as its way back (DeployWatch.ps1).
      2. Decides with Get-AutoDeployDecision (AutoDeploy.ps1), a pure
         function with Pester tests. Deploy only when the promoted sha is
         main's head, is not already running, the ratchet allows it, its
         stored verdict is clean and -Fast has a way back, it was never
         attempted, there is a way back, the lock is free, Vault is
         unsealed, both memory floors hold and it is outside quiet hours.
      3. Appends the decision to decisions.jsonl in -StateDir. Always.
      4. Counts how many ticks in a row the same BLOCKING reason has been
         the headline (streak.json). At 6 (an hour) it says so once: a
         `stuck` line in the JSONL and, in Live, one failed host-job run and
         one Hub incident. A lock left by a killed run, a sealed Vault or an
         unreadable Docker is then not a silent skip forever.
      5. Keeps a clock on the deploy gate itself (gate.json, TheHub #63535).
         An hour of questions with no verdict, whatever the headline was
         meanwhile, is one `gate_unanswered` line in the JSONL and, in Live,
         one Hub incident naming the last answer.

    THE STACK HOST (TheHub #63477). When the operator's config sets
    MykronosDeployTarget = 'stack-deploy', nothing of MyKronos runs on this
    host: what runs, the way back and the state after a deploy come from the
    host's deploy tool, the ratchet's token from the caller's own file, and
    Vault, Docker, its VM and backend/.env here are not read at all. There
    is no -Restore there either (StackDeployClient.ps1 says what replaces it).
    What runs there is two commits, the backend's and the frontend's, and
    both must be the same one: when they differ (split_release) nothing
    deploys, and in Live one incident names both commits, from the first
    tick that finds the host idle that way (a host running a call may be
    mid-release). A deploy lock held here does not silence it: a run that
    was cut off leaves its lock behind. AutoDeploy.ps1 says why no tick
    deploys over a split.

    -Mode DryRun (THE DEFAULT) stops after the decision: nothing is run,
    nothing is written to the Hub, the attempts memo is not touched.

    -Mode Live, on Deploy:
      - takes the deploy lock (DeployLock.ps1, shared with deploy.ps1) for
        the whole attempt, and records the sha in attempts.json as
        'started' BEFORE anything runs, so a watcher that dies mid-deploy
        has spent the attempt and the next tick does not stack a second run;
      - runs `deploy.ps1 -Tag <full sha> -Registry <the Registry setting> -Fast` in a
        child pwsh -NonInteractive (a prompt fails instead of hanging), its
        output to deploy-<sha12>-<stamp>.log. deploy.ps1 -Fast (TheHub
        #62424) reads the verdict promote stored for the sha's digests and
        refuses without one, asks the risk gate once without waiting, pulls
        by digest, brings compose up, waits for health, smokes /healthz,
        watches 15 minutes and switches back to the previous images on a
        breach; only a watch that held runs the Hub deploy recorder named in
        backend/.env. -NoFast runs deploy.ps1 without -Fast, as before;
      - judges it afterwards with Get-AutoDeployOutcome (pure, tested),
        reading deploy.ps1 -Fast's one `DEPLOY-RESULT {json}` line first
        (TheHub #63054): held is success, switched_back and superseded are
        failed with nothing to roll back, switch_back_failed is failed and
        rolls back. Only without the line (logged "no result line"), or
        for `error`, does health decide, as below:
          success               healthy on the new sha, exit 0
          success_with_warning  healthy on the new sha, non-zero exit: no
                                rollback of a healthy, correct stack
          not_attempted         a PRE-MOVE REFUSAL: deploy.ps1 failed (exit 1,
                                75 for the lock) and printed
                                `DEPLOY-PRE-MOVE-REFUSAL kind=<kind>` (the
                                gate refused or never scored it, a pull
                                failed, the lock was held): nothing moved,
                                the memo records attempted: false and the
                                kind as reason, the Hub run carries the
                                reason, and a later tick retries the sha
          failed                an ATTEMPT that went wrong: deploy.ps1 got
                                past its pre-move checks and the stack is
                                not healthy on the new sha: ROLL BACK (no
                                rollback when the old stack still answers).
                                The sha's one attempt is spent either way
          timeout               still running at -DeployTimeoutMin
      - rolls back by running deploy.ps1 -Restore with the tag of the sha
        that ran before, with -GateWaitMinutes 0. -Restore does not ask the
        ratchet, whose backend may be the thing that failed; deploy.ps1
        accepts it only for the sha its own ledger recorded the failed deploy
        replacing (D-183, operator decision 2026-11-15), and when the backend
        already runs that sha it resumes instead (kind=restore_resume,
        TheHub #63047);
      - reports ONE host-job run at the end (actor Watch-AutoDeploy, kind
        deploy; no "started ok" run that could read as a success) and, on
        anything but success, one Hub incident (room devops).

.PARAMETER Mode
    DryRun (default) or Live.

.PARAMETER SimulateFailedHealth
    Live only. Treat the post-deploy check as failed even when it passed, so
    the rollback path runs for real (story acceptance criterion 3). Never
    set by the scheduled task.

.PARAMETER NoFast
    TheHub #62424's way back: run deploy.ps1 without -Fast (a pull by the
    publish job's digest, the ratchet with its wait, the three-minute health
    wait and no watch). A switch-back inside deploy.ps1 -Fast leaves the old stack healthy, which
    this watcher reads as `failed` with nothing more to roll back. If the
    switch-back itself fails, the stack is not healthy on either sha and the
    -Restore rollback below runs, and what it does depends on where the
    backend is (TheHub #63047): still on the new sha, it restores the
    previous one in full; already back on the previous sha with a container
    left unstarted (incident #37835), it RESUMES (kind=restore_resume),
    starting only the containers on the previous sha that are not running,
    pulling nothing; any other mix refuses (restore_refused, the result is
    rollback_failed) and needs a person: see "Switch-back left a container
    unstarted" in docs/OPERATOR-TASKS.md.

.NOTES
    Exit codes, so LastTaskResult means something:
      0   deployed and confirmed (DryRun: would deploy)
      3   skipped; the reason is in decisions.jsonl
      1   the deploy failed (rolled back or not), or deploy.ps1 stopped
          before changing anything (not_attempted: retried next tick)
      75  another deploy held the lock (between deciding and starting, or
          inside deploy.ps1)
      124 deploy.ps1 still running after -DeployTimeoutMin; left running,
          the lock left held for a person
    ASCII only.
#>
[CmdletBinding()]
param(
    [ValidateSet('DryRun', 'Live')]
    [string]$Mode = 'DryRun',
    [string]$StateDir = '',
    # No -ConcourseUrl (TheHub #63313): Concourse is read where the deploy
    # verdict reads it, the operator's one setting (ConcourseRead.ps1).
    [string]$HubUrl = 'http://127.0.0.1:8000',
    # [TheHub #62803] The job's own scoped Hub credential (hsc_), sent as
    # X-Hub-Credential. -HubTokenFile is read only when this file is absent:
    # the rollback path, see Get-HubAuthHeader in AutoDeploy.ps1.
    [string]$HubCredentialFile = '',
    [string]$HubTokenFile = '',
    # [TheHub #63474] Empty is the operator's one registry setting.
    [string]$Registry = '',
    # On the stack-deploy target the default is 150 (see below).
    [ValidateRange(10, 600)][int]$DeployTimeoutMin = 90,
    [ValidateRange(2, 1000)][int]$StuckTicks = 6,
    [string]$TheHubLockDir = '',
    [switch]$SimulateFailedHealth,
    # [TheHub #62424] The waiting path back: deploy.ps1 without -Fast.
    [switch]$NoFast
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
. (Join-Path $here 'AutoDeploy.ps1')
. (Join-Path $here 'DeployLock.ps1')
# [TheHub #62774] deploy.ps1 -Fast's own readers (functions and pinned names
# only), so the decision asks -Fast's pre-move questions before it runs it.
. (Join-Path $here 'DeployVerdict.ps1')
. (Join-Path $here 'DeployWatch.ps1')
# [TheHub #63477] Where deploy.ps1 deploys: this host's Docker (local) or the
# stack host (stack-deploy), from the operator's private config. On the stack
# host the running sha, the way back and the state after a deploy come from
# the host's deploy tool, the same readers deploy.ps1 uses.
. (Join-Path $here 'StackDeployClient.ps1')

if (-not $StateDir) { $StateDir = Join-Path $env:LOCALAPPDATA 'mykronos\auto-deploy' }
if (-not $HubCredentialFile) { $HubCredentialFile = Join-Path $HOME '.mykronos-agents\mykronos-auto-deploy-hub.credential' }
if (-not $HubTokenFile) { $HubTokenFile = Join-Path $HOME '.mykronos-agents\mykronos-auto-deploy-hub.token' }
if (-not $TheHubLockDir) { $TheHubLockDir = Join-Path $env:LOCALAPPDATA 'Temp\thehub-deploy.lock' }
if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }

$jsonl = Join-Path $StateDir 'decisions.jsonl'
$attemptsFile = Join-Path $StateDir 'attempts.json'
$streakFile = Join-Path $StateDir 'streak.json'
$gateFile = Join-Path $StateDir 'gate.json'
$deployScript = Join-Path $here 'deploy.ps1'
$repoRoot = (Resolve-Path (Join-Path $here '..\..')).Path
$pwshPath = (Get-Process -Id $PID).Path
$hostJob = 'mykronos-auto-deploy'
$actor = 'Watch-AutoDeploy'

function Get-Short([string]$Sha) { if ($Sha -and $Sha.Length -gt 12) { return $Sha.Substring(0, 12) } return $Sha }
function Get-Stamp([DateTime]$At) { return $At.ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Invoke-Hub {
    # [TheHub #62803] The job's scoped credential (X-Hub-Credential), which
    # reaches the three operations this script calls and nothing else. Absent,
    # the Hub is simply not told; decisions.jsonl is the durable record.
    param([string]$Method, [string]$Path, $Body)
    $auth = Get-HubAuthHeader -CredentialFile $HubCredentialFile -LegacyTokenFile $HubTokenFile
    if ($auth.Warning) { Write-Host "WARN $($auth.Warning)" -ForegroundColor Yellow }
    $a = @{ Method = $Method; Uri = ($HubUrl.TrimEnd('/') + $Path); TimeoutSec = 30
        Headers = @{ $auth.Name = $auth.Value } }
    $auth = $null
    if ($null -ne $Body) {
        $a.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 8 -Compress))
        $a.ContentType = 'application/json; charset=utf-8'
    }
    $r = Invoke-RestMethod @a
    return $r
}

function Send-HostJobRun {
    # One run per attempt, at the end, naming who ran it and what kind of
    # job it was. There is deliberately no "started, ok" run: a watcher
    # that dies mid-deploy must never leave a success behind it.
    param([bool]$Ok, [string]$ErrorText, [hashtable]$Summary, [int]$DurationMs = 0)
    $s = @{ actor = $actor; kind = 'deploy' }
    foreach ($k in $Summary.Keys) { $s[$k] = $Summary[$k] }
    $body = @{ ok = $Ok; duration_ms = $DurationMs; summary = $s }
    if ($ErrorText) { $body.error = $ErrorText }
    try {
        Invoke-Hub -Method 'POST' -Path "/api/ops/host-jobs/$hostJob/run" -Body $body | Out-Null
        return 'recorded'
    } catch {
        $m = $_.Exception.Message
        if ($m -match '422') { $m = "the Hub has no '$hostJob' host job allow-listed yet" }
        Write-Host "WARN run not recorded in the Hub: $m" -ForegroundColor Yellow
        return "not recorded: $m"
    }
}

function Open-DeployIncident {
    # One open incident per source_ref: a sha's deploy, or a stuck reason.
    param([string]$Ref, [string]$Title, [string]$Detail, [string]$Severity = 'error')
    try {
        $open = @(Invoke-Hub -Method 'GET' -Path '/api/ops/devops/incidents?limit=100' -Body $null)
        $already = $open | Where-Object {
            ([string]$_.source_ref) -eq $Ref -and ([string]$_.status) -notin @('resolved', 'closed')
        } | Select-Object -First 1
        if ($already) { return "already open: #$($already.id)" }
    } catch {
        Write-Host "WARN could not list incidents: $($_.Exception.Message)" -ForegroundColor Yellow
    }
    $body = @{
        room = 'devops'; severity = $Severity; priority = $(if ($Severity -eq 'error') { 'high' } else { 'medium' })
        title = $Title
        impact = $Title.Substring(0, [Math]::Min(64, $Title.Length))
        detail = ($Detail + " Stop it: Disable-ScheduledTask -TaskName 'MyKronos Auto Deploy'.")
        source_capability = 'auto_deploy'
        source_ref = $Ref
        tags = @('auto-deploy', 'deploy', 'mykronos')
    }
    try {
        $inc = Invoke-Hub -Method 'POST' -Path '/api/incidents' -Body $body
        return "opened: #$($inc.id)"
    } catch {
        Write-Host "ERROR incident NOT opened: $($_.Exception.Message)" -ForegroundColor Red
        return "not opened: $($_.Exception.Message)"
    }
}

function Open-SplitIncident([string]$Backend, [string]$Frontend, [string]$Detail) {
    # [TheHub #63477] One incident per pair of commits, whichever sees it: the
    # run that left the split, a later tick, or the stuck alert.
    return (Open-DeployIncident -Ref "mykronos-auto-deploy:split:$(Get-Short $Backend):$(Get-Short $Frontend)" `
            -Title "MyKronos runs two commits: backend $(Get-Short $Backend), frontend $(Get-Short $Frontend)" -Detail (
            "$Detail Nothing deploys until both services run one commit. Backend: $Backend. Frontend: $Frontend. " +
            "At the stack host, read 'status' for both. A service that runs something other than its pin (drift) has to be settled first. " +
            "Then deploy the one that is behind at the commit the other one runs, and at ITS OWN digest for that commit: each service " +
            "has its own image, and the tool refuses the other service's digest. Its 'status' has that digest as last.digest when " +
            "last.sha is that commit and last.outcome is not refused or error. Otherwise (no call for that commit reached it, or a " +
            "later one took its place) read the digest in Concourse, in the 'pushed' line its publish job printed for that commit. " +
            "Putting the newer one back works the same way, at the older commit and its own digest for it."))
}

function Invoke-DeployScript {
    # deploy.ps1 in a child pwsh. -NonInteractive: if anything in it ever
    # prompts, the child fails instead of waiting for a keyboard nobody is at.
    # -RequireFullSha on the forward deploy: the decision's full 40-char sha,
    # never a prefix (61644). A rollback passes the running images' tag.
    # -Fast on the forward deploy only (TheHub #62424).
    param([string]$Tag, [string]$LogPath, [string[]]$Extra = @(), [switch]$RequireFullSha, [switch]$Restore, [switch]$Fast)
    $argList = Get-DeployScriptArgumentList -ScriptPath $deployScript -Tag $Tag -Registry $Registry `
        -Extra $Extra -RequireFullSha:$RequireFullSha -Restore:$Restore -Fast:$Fast
    $errPath = [IO.Path]::ChangeExtension($LogPath, '.err.log')
    $proc = Start-Process -FilePath $pwshPath -ArgumentList $argList -WorkingDirectory $here `
        -NoNewWindow -PassThru -RedirectStandardOutput $LogPath -RedirectStandardError $errPath
    $null = $proc.Handle
    if (-not $proc.WaitForExit($DeployTimeoutMin * 60 * 1000)) {
        # Not killed: a deploy.ps1 killed between compose down and up leaves
        # less running than either version. A person decides.
        return 124
    }
    $proc.WaitForExit()
    return $proc.ExitCode
}

function Invoke-StreakTick([string]$Reason, [string]$Detail, [string]$Sha, [scriptblock]$Incident = $null) {
    # Reads streak.json, counts this tick, and on the tick the same blocking
    # reason reaches -StuckTicks says so once (JSONL always; the Hub in Live).
    # -Incident opens the reason's own incident instead of the general one.
    $prev = $null
    try {
        if (Test-Path -LiteralPath $streakFile) { $prev = Get-Content -LiteralPath $streakFile -Raw | ConvertFrom-Json }
    } catch { $prev = $null }
    $streak = Step-AutoDeployStreak -Previous $prev -Reason $Reason -Threshold $StuckTicks
    try {
        Set-Content -LiteralPath $streakFile -Encoding ascii -Value (
            [ordered]@{ Reason = $streak.Reason; Count = $streak.Count; Alerted = $streak.Alerted } | ConvertTo-Json -Compress)
    } catch { Write-Host "WARN streak.json not written: $($_.Exception.Message)" -ForegroundColor Yellow }
    if (-not $streak.Alert) { return }
    $minutes = $streak.Count * 10
    $text = "MyKronos auto-deploy stuck: $Reason for $($streak.Count) ticks (~$minutes min)"
    $hub = 'not sent (DryRun)'
    $opened = $null
    if ($Mode -eq 'Live') {
        $hub = Send-HostJobRun -Ok $false -ErrorText "$text. $Detail" -Summary @{ phase = 'stuck'; reason = $Reason; ticks = $streak.Count; sha = (Get-Short $Sha) }
        $said = "Every tick for about $minutes minutes has skipped with '$Reason': $Detail " +
            "The watcher keeps skipping until the cause is cleared. Read decisions.jsonl in $StateDir."
        $opened = $(if ($Incident) { & $Incident $said } else { Open-DeployIncident -Ref "mykronos-auto-deploy:stuck:$Reason" -Title $text -Detail $said })
    }
    Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'stuck'; mode = $Mode; reason = $Reason; sha = $Sha
        ticks = $streak.Count; detail = $Detail; hub = $hub; incident = $opened }
    Write-Host "STUCK $Reason for $($streak.Count) ticks" -ForegroundColor Red
}

function Invoke-GateClock([string]$Outcome, $Ratchet, [DateTime]$NowUtc) {
    # Reads gate.json, counts this tick's question (Step-GateHealth) and says
    # so once when the gate has given no verdict for an hour: JSONL always,
    # the Hub in Live. A Hub that was not told, because it could not be or
    # because this is a DryRun, is told on the next Live tick: both modes keep
    # one gate.json. Returns the clock, for the decision line.
    $prev = $null
    try {
        if (Test-Path -LiteralPath $gateFile) { $prev = Get-Content -LiteralPath $gateFile -Raw | ConvertFrom-Json }
    } catch { $prev = $null }
    $gate = Step-GateHealth -Previous $prev -Outcome $Outcome -NowUtc $NowUtc
    if ($gate.Alert) {
        $answer = $(if ($gate.LastAnswerAt) { $gate.LastAnswerAt } else { 'none since this clock was first kept' })
        $detail = ("GET /api/oracle/deploy-gate has given no verdict to $($gate.Asks) questions in a row since $($gate.UnansweredSince). " +
            "Last answer: $answer. This time: $Outcome ($($Ratchet.Detail)).")
        $incident = 'not sent (DryRun)'
        if ($Mode -eq 'Live') {
            $incident = Open-DeployIncident -Ref 'mykronos-auto-deploy:gate-unanswered' `
                -Title 'MyKronos deploy gate has not answered for over an hour' -Detail (
                "$detail The gate fails closed, so nothing deploys until it answers. Read the backend's log for " +
                "'Deploy gate gave no verdict' and the gate_* inputs in decisions.jsonl in $StateDir.")
        }
        if ($Mode -ne 'Live' -or "$incident" -like 'not opened*') { $gate.Alerted = $false }
        Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'gate_unanswered'; mode = $Mode; reason = $Outcome
            detail = $detail; incident = $incident }
        Write-Host "GATE UNANSWERED since $($gate.UnansweredSince)" -ForegroundColor Red
    }
    try {
        Set-Content -LiteralPath $gateFile -Encoding ascii -Value ($gate | Select-Object -ExcludeProperty Alert | ConvertTo-Json -Compress)
    } catch { Write-Host "WARN gate.json not written: $($_.Exception.Message)" -ForegroundColor Yellow }
    return $gate
}

# [TheHub #63474] -Registry for one run, else the operator's setting
# (Get-RegistryEndpoint, through AutoDeploy.ps1). [review N7] Read here, once
# the state directory, decisions.jsonl and the streak exist: an unfit setting
# is a recorded skip that counts toward the stuck alert, never a tick that
# ends with no record. The message names the source, never the value.
try {
    $Registry = (Get-RegistryEndpoint -Registry $Registry).Registry
} catch {
    $why = "the registry setting is unfit: $($_.Exception.Message)"
    Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'decision'; mode = $Mode; action = 'Skip';
        reason = 'registry_setting'; detail = $why }
    Write-Host "SKIP registry_setting: $why" -ForegroundColor Yellow
    Invoke-StreakTick -Reason 'registry_setting' -Detail $why -Sha $null
    exit 3
}

# ---------------------------------------------------------------- collect

$tickStart = [DateTime]::UtcNow
try {
    $stackTarget = Get-MykronosDeployTarget
} catch {
    # Fail closed: a target that cannot be read is never read as "local".
    $why = "the deploy target could not be read: $($_.Exception.Message)"
    Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'decision'; mode = $Mode; action = 'Skip'; reason = 'target_invalid'; detail = $why }
    Write-Host "SKIP target_invalid: $why" -ForegroundColor Yellow
    Invoke-StreakTick -Reason 'target_invalid' -Detail $why -Sha $null
    exit 3
}
$remote = [bool]$stackTarget.Remote
# What the ratchet is asked with: backend/.env, or on the stack host the
# caller's own file (Get-StackDeployCallerFile), which is all deploy.ps1 has
# there too. One it cannot use is a recorded skip, before anything is asked.
$callerEnv = Join-Path $repoRoot 'backend\.env'
if ($remote) {
    try {
        $callerEnv = Get-StackDeployCallerFile -Target $stackTarget
    } catch {
        $why = "the stack-deploy target's own values: $($_.Exception.Message)"
        Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'decision'; mode = $Mode; action = 'Skip'; reason = 'caller_file'; detail = $why }
        Write-Host "SKIP caller_file: $why" -ForegroundColor Yellow
        Invoke-StreakTick -Reason 'caller_file' -Detail $why -Sha $null
        exit 3
    }
    # Two services one after the other, each watched for 15 minutes by the
    # host, and a lost answer read back for up to 55: 90 minutes could end
    # the wait in the middle of a deploy that is going well. Below the task's
    # own 4-hour limit.
    if (-not $PSBoundParameters.ContainsKey('DeployTimeoutMin')) { $DeployTimeoutMin = 150 }
}
$promote = Get-PromotedSha
$mainHead = Get-MainHead -RepoRoot $repoRoot
$stackWayBack = $null
$frontendRunning = $null
$stackNow = $null
if ($remote) {
    # One read of both services: the pair each runs and is pinned to (the way
    # back and the rollback supply) and both stamps (what runs). With no way
    # back to name (busy, drift, a stamp missing) both are read again, for the
    # commits alone: what runs is never the backend's word for the two.
    $stackWayBack = Get-StackDeployWayBack -Target $stackTarget
    if ($stackWayBack) {
        $running = $stackWayBack.BackendSha
        $frontendRunning = $stackWayBack.FrontendSha
    } else {
        $stackNow = Get-StackDeployStackState -Target $stackTarget
        $running = $stackNow.Sha
        $frontendRunning = $stackNow.FrontendSha
    }
    $rollbackSupply = Get-AutoDeployStackRollback -StackWayBack $stackWayBack -Running $running
} else {
$running = Get-RunningSha
$rollbackSupply = Get-RollbackImage -Sha $running -Registry $Registry
}
# D-183: the ratchet's answer about the promoted sha over the running one,
# asked where production runs (the target's platform).
$gateWatch = [Diagnostics.Stopwatch]::StartNew()
$ratchet = Get-RatchetAnswer -Sha $promote.Sha -Deployed $running `
    -EnvPath $callerEnv -PlatformUrl $stackTarget.PlatformUrl
$gateSeconds = [Math]::Round($gateWatch.Elapsed.TotalSeconds, 1)
$gateOutcome = Get-RatchetOutcome -Ratchet $ratchet -PromotedSha $promote.Sha
$gateClock = Invoke-GateClock -Outcome $gateOutcome -Ratchet $ratchet -NowUtc $tickStart
# deploy.ps1 refuses a rise nobody records there; so does this, rather than
# start a run every tick that ends in that refusal. After the clock: a verdict
# is an answer whatever the caller makes of it, and a gate that gave none has
# no `allow` to turn into one.
if ($remote) { $ratchet = ConvertTo-UnrecordedRatchet -Answer $ratchet }
# [TheHub #62774] What deploy.ps1 -Fast would refuse before anything moves:
# no clean stored verdict, or no way back. Asked by its own readers, read-only,
# on every tick whose promoted sha differs from what runs. That is not rare: a
# sha that was attempted and rolled back, or is still waiting on a gate, keeps
# differing, so most ticks read the verdict.
# Only a tick where production already runs the promoted sha asks nothing. The
# decision ignores the answer for an attempted sha (already_attempted).
$fastVerdict = $null
$wayBack = $null
if (-not $NoFast -and $promote.Sha -and $running -and -not (Test-ShaMatch $promote.Sha $running)) {
    $fastVerdict = Get-AutoDeployFastVerdict -Sha $promote.Sha
    $wayBack = Get-AutoDeployWayBack -Target $stackTarget -StackWayBack $stackWayBack
}
$lockPath = Get-MykronosDeployLockPath
$lockHeld = Test-Path -LiteralPath $lockPath
$otherHeld = Test-Path -LiteralPath $TheHubLockDir
# This host's Vault and Docker VM: not asked when nothing runs here.
$sealed = $(if ($remote) { $null } else { Get-VaultSealed })
$vmFree = $(if ($remote) { $null } else { Get-VmFreeMB })
$winFree = Get-WindowsFreeMB
try {
    $attempts = @(Read-AutoDeployAttemptList -Path $attemptsFile)
} catch {
    # Fail closed: an attempts memo that cannot be read must not read as
    # "never attempted".
    $why = "attempts.json could not be parsed: $($_.Exception.Message)"
    Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'decision'; mode = $Mode; action = 'Skip';
        reason = 'attempts_unread'; detail = $why }
    Write-Host "SKIP attempts_unread: $attemptsFile could not be parsed" -ForegroundColor Yellow
    Invoke-StreakTick -Reason 'attempts_unread' -Detail $why -Sha $promote.Sha
    exit 3
}

$decision = Get-AutoDeployDecision -PromotedSha $promote.Sha -MainHead $mainHead -RunningSha $running `
    -LockHeld $lockHeld -OtherDeployRunning $otherHeld -VaultSealed $sealed -VmFreeMB $vmFree `
    -WindowsFreeMB $winFree -NowUtc $tickStart -Attempts $attempts -RollbackAvailable $rollbackSupply.Available `
    -Ratchet $ratchet -Fast (-not $NoFast) -FastVerdict $fastVerdict -WayBack $wayBack -Mode $Mode -RemoteTarget $remote `
    -FrontendSha $frontendRunning

$inputs = [ordered]@{
    target = $stackTarget.Kind
    promoted_sha = $promote.Sha; promote_build = $promote.Build; main_head = $mainHead; running_sha = $running
    gate_outcome = $gateOutcome; gate_seconds = $gateSeconds; gate_last_answer_at = $gateClock.LastAnswerAt
    ratchet_allow = $(if ($ratchet) { $ratchet.allow } else { $null })
    ratchet_codes = $(if ($ratchet) { @($ratchet.reasons | ForEach-Object { $_.code }) } else { @() })
    fast = (-not $NoFast)
    fast_verdict_state = $(if ($fastVerdict) { $fastVerdict.State } else { $null })
    fast_verdict_kind = $(if ($fastVerdict) { $fastVerdict.Kind } else { $null })
    fast_verdict_build = $(if ($fastVerdict) { $fastVerdict.Build } else { $null })
    way_back = $wayBack
    rollback_available = $rollbackSupply.Available; rollback_tag = $rollbackSupply.Tag; rollback_detail = $rollbackSupply.Detail
    lock_held = $lockHeld; thehub_lock_held = $otherHeld; vault_sealed = $sealed
    vm_free_mb = $vmFree; windows_free_mb = $winFree
}
if ($remote) { $inputs['running_frontend_sha'] = $frontendRunning }
Write-AutoDeployJsonl -Path $jsonl -Entry @{
    event = 'decision'; mode = $Mode; action = $decision.Action; reason = $decision.Reason
    detail = $decision.Detail; reasons = @($decision.Reasons | ForEach-Object { $_.Code })
    checks = @($decision.Checks); sha = $decision.Sha; inputs = $inputs
}
$prefix = $(if ($Mode -eq 'DryRun') { 'DRYRUN ' } else { '' })
foreach ($r in $decision.Reasons) { Write-Host "${prefix}skip $($r.Code): $($r.Detail)" }
Write-Host "${prefix}decision=$($decision.Action) reason=$($decision.Reason) sha=$(Get-Short $decision.Sha)"
$splitNow = $(if ($remote) { Get-StackSplit -Backend $running -Frontend $frontendRunning } else { $null })
$splitIncident = $(if ($splitNow) { { param([string]$Said) Open-SplitIncident -Backend $running -Frontend $frontendRunning -Detail $Said } } else { $null })
Invoke-StreakTick -Reason $decision.Reason -Detail $decision.Detail -Sha $decision.Sha -Incident $splitIncident
if ($splitNow) {
    # Said on the first tick that finds the host idle that way, whatever the
    # headline is. While a call runs there a release may be under way; if it
    # never ends, the stuck alert above opens the same incident.
    $told = $(if ($stackNow -and 'busy' -in @($stackNow.Backend, $stackNow.Frontend)) { 'not opened yet: the stack host is running a call' }
        elseif ($Mode -ne 'Live') { 'not sent (DryRun)' }
        else {
            & $splitIncident ("Seen by a tick, promoted $(Get-Short $promote.Sha)$(if ($stackNow) { ", backend=$($stackNow.Backend) frontend=$($stackNow.Frontend)" })." +
                $(if ($lockHeld) { " A deploy lock is held here by $(Format-MykronosDeployLockOwner (Read-MykronosDeployLockOwner -Path $lockPath)): " +
                        'a run that was cut off leaves it, and a person clears it once nothing runs ' +
                        '(a release between its two services this very minute looks the same).' } else { '' }))
        })
    Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'split'; mode = $Mode; reason = 'split_release'; sha = $decision.Sha
        detail = $splitNow; incident = $told }
    Write-Host "SPLIT $splitNow ($told)" -ForegroundColor Red
}

if ($decision.Action -ne 'Deploy') { exit 3 }
if (-not $decision.Execute) { exit 0 }

# ---------------------------------------------------------------- deploy (Live)

$sha = $decision.Sha
$s12 = Get-Short $sha
$previous = $running
$previousTag = $rollbackSupply.Tag
$lock = Enter-MykronosDeployLock -Holder "Watch-AutoDeploy.ps1 $s12"
if (-not $lock.Acquired) {
    $owner = Format-MykronosDeployLockOwner $lock.Owner
    $hub = Send-HostJobRun -Ok $false -ErrorText "lost the deploy lock to $owner before starting $s12" -Summary @{
        phase = 'end'; sha = $s12; result = 'lost_lock'; exit = 75 }
    Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'deploy'; mode = $Mode; sha = $sha; result = 'lost_lock'; exit = 75
        detail = "lock taken between deciding and starting by $owner"; hub = $hub }
    exit 75
}

$exitCode = 1
$timedOut = $false
try {
    $env:MYKRONOS_DEPLOY_LOCK_TOKEN = $lock.Token
    Save-AutoDeployAttempt -Path $attemptsFile -Sha $sha -Result 'started' -Extra @{ previous = $previous; previous_tag = $previousTag }
    $startUtc = [DateTime]::UtcNow
    $stamp = $startUtc.ToString('yyyyMMddTHHmmssZ')
    $deployLog = Join-Path $StateDir "deploy-$s12-$stamp.log"
    Write-AutoDeployJsonl -Path $jsonl -Entry @{ event = 'deploy_start'; mode = $Mode; sha = $sha
        previous = $previous; previous_tag = $previousTag; log = $deployLog }
    Write-Host "DEPLOY $s12 (previous $(Get-Short $previous), rollback tag $previousTag): deploy.ps1 -Tag $sha -Registry $Registry$(if (-not $NoFast) { ' -Fast' }); output $deployLog"

    # The remote-tracking ref only; the working tree does not move. deploy.ps1
    # reads commits in this checkout (the nearest-scored walk, the Hub
    # recorder's since..sha range), and a checkout that never fetched H
    # would read none of them.
    & git -C $repoRoot fetch --quiet origin '+refs/heads/main:refs/remotes/origin/main' 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host "WARN git fetch origin main exit $LASTEXITCODE; deploying anyway" -ForegroundColor Yellow }

    $code = Invoke-DeployScript -Tag $sha -LogPath $deployLog -RequireFullSha -Fast:(-not $NoFast)
    $deployEnd = [DateTime]::UtcNow
    $after = $(if ($remote) { Get-StackDeployStackState -Target $stackTarget } else { Get-StackState })
    if ($SimulateFailedHealth) { Write-Host 'SimulateFailedHealth: treating the post-deploy check as failed.' -ForegroundColor Yellow }
    # A refusal before anything moved is said by deploy.ps1 itself: a failing
    # exit and one DEPLOY-PRE-MOVE-REFUSAL line (61644).
    $deployLines = @()
    foreach ($p in @($deployLog, [IO.Path]::ChangeExtension($deployLog, '.err.log'))) {
        try { if (Test-Path -LiteralPath $p) { $deployLines += @(Get-Content -LiteralPath $p) } } catch { Write-Verbose "unread: $p" }
    }
    $preMove = Get-PreMoveRefusal -Code $code -Lines $deployLines
    # [TheHub #63054, N5] What deploy.ps1 -Fast says it did is read first;
    # health decides only when it said nothing (or `error`).
    $deployResult = Get-DeployResultLine -Lines $deployLines
    $resultLine = $(if ($deployResult) { "$($deployResult.outcome)" } else { 'absent' })
    if (-not $deployResult) {
        Write-Host "no result line: deploy.ps1 printed no DEPLOY-RESULT line in $deployLog; the outcome is inferred from health." -ForegroundColor Yellow
    }
    $splitAfter = $(if ($remote) { Get-StackSplit -Backend $after.Sha -Frontend $after.FrontendSha } else { $null })
    $outcome = Get-AutoDeployOutcome -Code $code -PreMoveRefusal $preMove -DeployResult $deployResult -Split $splitAfter `
        -HealthyOnNew (Test-StackOn $after $sha -RemoteTarget $remote) `
        -HealthyOnPrevious ([bool]$previous -and (Test-StackOn $after $previous -RemoteTarget $remote)) `
        -PreviousKnown ([bool]$previousTag) -Simulate ([bool]$SimulateFailedHealth) `
        -RemoteTarget ($remote -or ($deployResult -and "$($deployResult.target)" -eq 'stack-deploy'))
    $result = $outcome.Result
    $rollback = 'not-needed'
    $rollbackCode = $null
    $rollbackLog = $null
    if ($result -eq 'timeout') {
        $timedOut = $true
        $rollback = 'not-attempted (deploy.ps1 still running)'
    } elseif ($result -eq 'failed' -and $remote) {
        # [TheHub #63477] No -Restore on the stack host: deploy.ps1 switched
        # back itself, and what it could not put back needs a person.
        $rollback = $(if ($deployResult -and "$($deployResult.outcome)" -eq 'switched_back' -and -not $splitAfter) { 'done by deploy.ps1 on the stack host (switched_back)' }
            else { 'not here: the stack-deploy target has no -Restore; a person reads status on the stack host' })
    } elseif ($result -eq 'failed' -and -not $outcome.Rollback) {
        $rollback = 'impossible (no previous tag was recorded)'
    } elseif ($outcome.Rollback) {
        Write-Host "Health check failed for $s12 (backend=$($after.Backend) frontend=$($after.Frontend) sha=$(Get-Short $after.Sha)); rolling back to $previousTag." -ForegroundColor Red
        $rollbackLog = Join-Path $StateDir "rollback-$s12-to-$(Get-Short $previousTag)-$stamp.log"
        $rollbackCode = Invoke-DeployScript -Tag $previousTag -LogPath $rollbackLog -Extra @('-GateWaitMinutes', '0') -Restore
        $restored = Get-StackState
        if ($rollbackCode -eq 0 -and (Test-StackOn $restored $previous)) {
            $result = 'rolled_back'
            $rollback = "ok to $(Get-Short $previous)"
        } else {
            $result = 'rollback_failed'
            $rollback = "failed to $(Get-Short $previous): exit $rollbackCode, backend=$($restored.Backend) frontend=$($restored.Frontend) sha=$(Get-Short $restored.Sha)"
            if ($rollbackCode -eq 124) { $timedOut = $true }
        }
    }
    $endUtc = [DateTime]::UtcNow
    $durationMs = [int]($endUtc - $startUtc).TotalMilliseconds

    # not_attempted gives the sha back: the next tick may try it again.
    Save-AutoDeployAttempt -Path $attemptsFile -Sha $sha -Result $result -Extra @{
        previous = $previous; previous_tag = $previousTag; exit = $code; why = $outcome.Why
        attempted = $outcome.Counted; reason = $outcome.Reason
        release = $(if ($deployResult.before) { @{ before = $deployResult.before; steps = @($deployResult.steps) } }) }
    $ok = ($result -in @('success', 'success_with_warning'))
    $hub = Send-HostJobRun -Ok $ok -ErrorText $(if (-not $ok) { "deploy $s12 $result exit ${code}: $($outcome.Why); rollback $rollback" } else { $null }) -Summary @{
        phase = 'end'; sha = $s12; previous = (Get-Short $previous); result = $result; exit = $code
        attempted = $outcome.Counted; reason = $outcome.Reason
        rollback = $rollback; started_at = (Get-Stamp $startUtc); deploy_finished_at = (Get-Stamp $deployEnd)
        finished_at = (Get-Stamp $endUtc); simulated_failure = [bool]$SimulateFailedHealth
    } -DurationMs $durationMs
    $incident = $null
    if ($result -ne 'success') {
        $retry = $(if ($outcome.Counted) {
                "The watcher will not retry $s12 (one attempt per sha); a new promoted main head re-arms it, or remove $s12 from attempts.json in $StateDir."
            } else {
                "Nothing changed, so $s12 is not counted as attempted and the next tick that passes every rule tries it again."
            })
        # success_with_warning: the deploy succeeded (healthy on H) and a
        # later step failed. Said as a warning, not an error.
        $sev = $(if ($result -eq 'success_with_warning') { 'warn' } else { 'error' })
        $title = $(if ($result -eq 'success_with_warning') {
                "MyKronos auto-deploy of $s12 succeeded with a warning (exit $code)"
            } elseif ($outcome.Reason) { "MyKronos auto-deploy of $s12 not attempted: $($outcome.Reason)"
            } else { "MyKronos auto-deploy of $s12 $result" })
        $said = "Watch-AutoDeploy.ps1 ran deploy.ps1 -Tag $sha -Registry $Registry. result=$result exit=$code ($($outcome.Why)) " +
            "backend=$($after.Backend) frontend=$($after.Frontend) running=$(Get-Short $after.Sha)" +
            $(if ($remote) { " frontend_running=$(Get-Short $after.FrontendSha)" } else { '' }) + " rollback=$rollback. " +
            "Output: $deployLog" + $(if ($rollbackLog) { "; rollback output: $rollbackLog." } else { '.' })
        $incident = $(if ($outcome.Reason -eq 'split_release') { Open-SplitIncident -Backend $after.Sha -Frontend $after.FrontendSha -Detail $said }
            else { Open-DeployIncident -Ref "mykronos-auto-deploy:$sha" -Title $title -Severity $sev -Detail "$said $retry" })
    }
    $entry = @{
        event = 'deploy'; mode = $Mode; sha = $sha; previous = $previous; previous_tag = $previousTag; result = $result
        exit = $code; why = $outcome.Why; counted = $outcome.Counted; attempted = $outcome.Counted; reason = $outcome.Reason
        result_line = $resultLine
        backend = $after.Backend; frontend = $after.Frontend; running_after = $after.Sha
        rollback = $rollback; rollback_exit = $rollbackCode; simulated_failure = [bool]$SimulateFailedHealth
        started_at = (Get-Stamp $startUtc); finished_at = (Get-Stamp $endUtc)
        duration_ms = $durationMs; log = $deployLog; rollback_log = $rollbackLog; hub = $hub; incident = $incident
    }
    if ($remote) { $entry['frontend_running_after'] = $after.FrontendSha }
    Write-AutoDeployJsonl -Path $jsonl -Entry $entry
    Write-Host "RESULT $s12 $result exit=$code rollback=$rollback ($([int]($durationMs / 1000)) s)"
    $exitCode = $(if ($ok) { 0 } elseif ($timedOut) { 124 } elseif ($code -eq 75) { 75 } else { 1 })
} finally {
    Remove-Item Env:\MYKRONOS_DEPLOY_LOCK_TOKEN -ErrorAction SilentlyContinue
    # A deploy.ps1 still running keeps the lock: releasing it would let the
    # next tick, or a hand deploy, start beside it.
    if (-not $timedOut) { Exit-MykronosDeployLock $lock }
}
exit $exitCode
