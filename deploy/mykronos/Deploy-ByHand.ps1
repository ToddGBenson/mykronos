<#
.SYNOPSIS
    MyKronos production by a person's hand, on the stack-deploy target
    (TheHub #63619): deploy a commit, force a refused rise, or put the
    previous pair back. RUN IT YOURSELF; agents never do.

.DESCRIPTION
      .\Deploy-ByHand.ps1 -Action Check
      .\Deploy-ByHand.ps1 -Action Deploy -Tag <40 hex>
      .\Deploy-ByHand.ps1 -Action Deploy -Tag <40 hex> -Force -Reason "<why>"
      .\Deploy-ByHand.ps1 -Action Back -Reason "<why>"
    Add -DryRun to any: it reads local files only and contacts nothing.

    DEPLOY runs deploy.ps1 -Fast with a person's admin token: the ratchet is
    asked the recorded question, the score, rise and reasons are shown, and
    nothing moves without a y. FORCE is for a raised score and nothing else
    (Get-ForceBlocker, deploy.ps1); its token is typed here every time, never
    passed in, and a second y is asked.

    BACK asks MyKronos nothing, so it works while MyKronos is down. It takes
    the newest deploy on record whose commit runs now, by hand or by the
    task, and puts back the pair that deploy replaced. The digests come from
    this host's own signed ledger line, or else from CI's publish record. It
    goes back once: what a BACK replaced is not a way back. The reason is
    written down before anything moves.

    ONE LOCK, the scheduled task's own (DeployLock.ps1), from before the
    first question to the end. A lock left behind refuses.

    CTRL+C. Before "deploy mykronos-backend" is printed: nothing moved. After
    it: the host finishes the one call it is running, whatever happens here,
    and the other service may be left on the other commit. Then: -Action
    Check, and -Action Back once the host is idle. The lock is released and
    the token dropped in every case.

    EXIT CODES  0 done; 1 it failed after it had begun, or its end is not
    known; 3 refused, nothing moved; 75 another deploy holds the lock.

.PARAMETER TaskState
    The Auto Deploy task's attempts.json, when the task runs as an account of
    its own. If it is there and cannot be read, BACK refuses: a newer deploy
    could be in it.

.NOTES
    ASCII only. Windows PowerShell 5.1 and pwsh 7.
#>
[CmdletBinding()]
param(
    [ValidateSet('Check', 'Deploy', 'Back')][string]$Action = 'Check',
    [string]$Tag = '',
    [switch]$Force,
    [string]$Reason = '',
    [switch]$DryRun,
    [securestring]$AdminToken,
    [securestring]$PerimeterToken,
    [string]$TaskState = ''
)
$ErrorActionPreference = 'Stop'
$DebugPreference = 'SilentlyContinue'   # pwsh -Debug prints a web call's headers
. (Join-Path $PSScriptRoot 'StackDeployClient.ps1')
. (Join-Path $PSScriptRoot 'DeployLock.ps1')
$ledger = Join-Path $PSScriptRoot 'deploy-risk-log.jsonl'
$shaForm = '^[0-9a-f]{40}$'
$taskFile = $TaskState

function Exit-Refused([string]$Why) { Write-Host "REFUSED: $Why Nothing was deployed." -ForegroundColor Red; exit 3 }
function Read-CallerValue([string]$Name) {
    # BACK goes on without the caller's file: it then has no signed pair.
    try { $f = Get-StackDeployCallerFile -Target $target } catch { return $null }
    foreach ($l in @(Get-Content -LiteralPath $f)) { if ("$l" -cmatch "^$Name=(.*)$") { return $Matches[1].Trim() } }
    return $null
}
function Get-DeployRecord {
    # Every deploy and BACK on record, oldest first: At, Tag, Previous, IsBack, Line.
    $all = @()
    if (Test-Path -LiteralPath $ledger) {
        foreach ($l in @(Get-Content -LiteralPath $ledger)) {
            if (-not "$l".Trim()) { continue }
            try { $e = $l | ConvertFrom-Json } catch { throw 'a line of deploy-risk-log.jsonl is not JSON' }
            if ("$($e.event)" -cin @('deploying', 'back')) {
                $all += [pscustomobject]@{ At = ([datetimeoffset]$e.at).UtcDateTime; Tag = "$($e.tag)"; Previous = "$($e.previous)"; IsBack = ($e.event -ceq 'back'); Line = $e }
            }
        }
    }
    if ($taskFile) {
        $text = ''
        try { $text = [IO.File]::ReadAllText($taskFile) } catch {
            $inner = $_.Exception.GetBaseException()
            if ($inner -isnot [IO.FileNotFoundException] -and $inner -isnot [IO.DirectoryNotFoundException]) { throw "the task's record $taskFile cannot be read ($($inner.GetType().Name))" }
        }
        if ($text.Trim()) {
            try { $tried = @($text | ConvertFrom-Json) } catch { throw "the task's record $taskFile is not JSON" }
            foreach ($e in $tried) {
                if ($e.attempted) { $all += [pscustomobject]@{ At = ([datetimeoffset]$e.at).UtcDateTime; Tag = "$($e.sha)"; Previous = "$($e.previous)"; IsBack = $false; Line = $null } }
            }
        }
    }
    return @($all | Sort-Object At)
}
function Find-WayBack([object[]]$Records, [string[]]$Runs) {
    # The newest record whose commit runs, when everything that runs is that
    # commit or the one it replaced. Returns Record, or Why.
    for ($i = $Records.Count - 1; $i -ge 0; $i--) {
        $r = $Records[$i]
        if ($Runs -cnotcontains $r.Tag) { continue }
        # A BACK stopped halfway leaves both commits running: the deploy it was
        # undoing is further down, and says where to finish.
        if ($r.IsBack -and $Runs -ccontains $r.Previous) { continue }
        if ($r.IsBack) { return @{ Why = "what runs ($($r.Tag)) was put there by a BACK, and it goes back once. Deploy a commit with -Action Deploy." } }
        if ($r.Previous -cnotmatch $shaForm -or $r.Previous -ceq $r.Tag) { return @{ Why = "the deploy of $($r.Tag) recorded no previous commit." } }
        $odd = @($Runs | Where-Object { $_ -cne $r.Tag -and $_ -cne $r.Previous })
        if ($odd.Count) { return @{ Why = "$($odd -join ', ') runs too, which the deploy of $($r.Tag) neither shipped nor replaced." } }
        return @{ Record = $r }
    }
    return @{ Why = "no deploy on record put $($Runs -join ' or ') there, so nothing says what ran before it." }
}
function Get-PreviousPair($Record) {
    # The digests of the pair to put back: the signed ledger line, or CI's
    # publish record. Never an unsigned line.
    $e = $Record.Line
    $key = Read-CallerValue 'MYKRONOS_LEDGER_KEY'
    if ($e -and $key -and $e.pair_mac -and (Get-LedgerMac -Key $key -Text (Get-PairMacText -Entry $e)) -ceq "$($e.pair_mac)") {
        return @{ Backend = "$($e.switch_back_backend)"; Frontend = "$($e.switch_back_frontend)"; From = "this host's signed ledger line" }
    }
    . (Join-Path $PSScriptRoot 'DeployVerdict.ps1')
    $p = Get-PublishedDigest -Sha $Record.Previous
    if ($p.State -ceq 'clean') { return @{ Backend = $p.Backend; Frontend = $p.Frontend; From = "CI's publish record ($($p.Build))" } }
    return @{ Why = "there is no signed ledger line for $($Record.Previous), and CI's publish record does not name its digests ($($p.State): $($p.Detail))." }
}
function Write-HandLedger([hashtable]$Entry) {
    $Entry['at'] = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $Entry['user'] = $env:USERNAME; $Entry['host'] = $env:COMPUTERNAME
    Add-Content -LiteralPath $ledger -Value ($Entry | ConvertTo-Json -Compress -Depth 6) -ErrorAction Stop
}
function Send-BackRecord([hashtable]$Detail, [string]$Sha, [string]$From) {
    # The Hub's copy, through the recorder deploy.ps1 uses. Never fatal.
    $rec = Read-CallerValue 'MYKRONOS_DEPLOY_RECORDER'
    if (-not $rec -or -not (Test-Path -LiteralPath $rec)) { Write-Host 'No deploy recorder: the Hub was not told. The local ledger has it.' -ForegroundColor Yellow; return }
    $a = @('--repo', 'mykronos', '--sha', $Sha, '--checkout', (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path, '--since', $From)
    try {
        $env:MYKRONOS_DEPLOY_DETAIL = $Detail | ConvertTo-Json -Compress
        if ($rec -like '*.py') { & python $rec @a } else { & $rec @a }
        if ($LASTEXITCODE -ne 0) { Write-Host "The deploy recorder exited $LASTEXITCODE; the Hub was not told. The local ledger has it." -ForegroundColor Yellow }
    } catch { Write-Host "The deploy recorder could not run: $($_.Exception.Message). The local ledger has it." -ForegroundColor Yellow }
    finally { $env:MYKRONOS_DEPLOY_DETAIL = $null }
}

try { $target = Get-MykronosDeployTarget } catch { Exit-Refused $_.Exception.Message }
if (-not $target.Remote) { Exit-Refused "MykronosDeployTarget is '$($target.Kind)' ($($target.Source)). This script is for stack-deploy; on this host use deploy.ps1, and deploy.ps1 -Restore to go back." }
if ($Action -ceq 'Deploy' -and $Tag -cnotmatch $shaForm) { Exit-Refused '-Action Deploy needs -Tag, the full 40-character commit.' }
if ($Force -and $Action -cne 'Deploy') { Exit-Refused '-Force goes with -Action Deploy only.' }
if ($Force -and $AdminToken) { Exit-Refused '-Force takes no token from a caller: it is typed here, by you, each time.' }

if ($DryRun) {
    Write-Host "DRY RUN of $Action`: nothing is contacted, no token is asked for, nothing is written." -ForegroundColor Cyan
    Write-Host "  target  ssh alias $($target.Alias); the platform is asked at $($target.PlatformUrl)"
    Write-Host "  lock    $(Get-MykronosDeployLockPath) ($(if (Test-Path -LiteralPath (Get-MykronosDeployLockPath)) { 'HELD: a run would refuse' } else { 'free' }))"
    if ($Action -ceq 'Deploy') { Write-Host "  a run   status of both services; deploy.ps1 -Fast -Tag $Tag$(if ($Force) { ' -Force' }): the stored verdict, the recorded question, your y$(if ($Force) { ', a second y' }), check and deploy of both" }
    else {
        try { $n = @(Get-DeployRecord)[-1] } catch { Exit-Refused "$($_.Exception.Message)." }
        Write-Host "  newest deploy on record: $(if ($n) { "$($n.Tag) over $($n.Previous)$(if ($n.IsBack) { ', a BACK' })" } else { 'none' }). What runs decides; that is asked in a real run."
    }
    exit 0
}

$lock = $null
$began = $false
$ended = $false
$code = 3
try {
    if ($Action -cne 'Check') {
        $lock = Enter-MykronosDeployLock -Holder "Deploy-ByHand.ps1 -Action $Action"
        if (-not $lock.Acquired) {
            Write-Host "Another MyKronos deploy holds $($lock.Path) ($(Format-MykronosDeployLockOwner $lock.Owner)). Nothing was asked. If nothing is running, look at what it left behind first (-Action Check), then remove that directory." -ForegroundColor Red
            exit 75
        }
    }
    $why = @{}
    $now = Get-StackDeployWayBack -Target $target -Why $why
    if (-not $now) {
        if ($why.Kind -ceq 'unread') {
            Exit-Refused ("the stack host's deploy tool did not answer ($($why.Detail)). If it was never installed: it is installed at that host's own console, by the operator, " +
                'and nothing deploys before that. Else: is the key loaded and the alias right?')
        }
        Exit-Refused "the stack host is not at rest: $($why.Kind). $($why.Detail)."
    }
    Write-Host "Runs now: backend $($now.BackendSha), frontend $($now.FrontendSha)$(if ($now.BackendSha -cne $now.FrontendSha) { ' - SPLIT' })"

    if ($Action -ceq 'Deploy') {
        if ($Force -and $Reason.Trim().Length -lt 10) { $Reason = Read-Host 'Why does this ship although it is refused? (at least 10 characters; recorded)' }
        if ($Force -and $Reason.Trim().Length -lt 10) { Exit-Refused 'a forced deploy needs a reason of at least 10 characters.' }
        if (-not $AdminToken) { $AdminToken = Read-Host -AsSecureString -Prompt 'MyKronos admin token (hidden)' }
        if (-not $AdminToken -or $AdminToken.Length -eq 0) { Exit-Refused 'no admin token was given.' }
        $a = @{ Tag = $Tag; Fast = $true; AdminToken = $AdminToken }
        if ($PerimeterToken) { $a['PerimeterToken'] = $PerimeterToken }
        if ($Force) { $a['Force'] = $true; $a['ForceReason'] = $Reason }
        $env:MYKRONOS_DEPLOY_LOCK_TOKEN = $lock.Token
        $began = $true
        $said = [Collections.Generic.List[string]]::new()
        try {
            & (Join-Path $PSScriptRoot 'deploy.ps1') @a 6>&1 | ForEach-Object {
                $said.Add("$_")
                $c = $(if ($_ -is [Management.Automation.InformationRecord]) { $_.MessageData.ForegroundColor })
                if ($null -ne $c -and [int]$c -ge 0) { Write-Host "$_" -ForegroundColor $c } else { Write-Host "$_" }
            }
            $code = 0
        } catch {
            Write-Host $_.Exception.Message -ForegroundColor Red
            $code = 1
        }
        if (@($said | Where-Object { $_ -clike 'DEPLOY-PRE-MOVE-REFUSAL *' }).Count) { $code = 3 }
        $ended = $true
        exit $code
    }

    $found = @{ Why = '' }
    try { $found = Find-WayBack -Records @(Get-DeployRecord) -Runs @($now.BackendSha, $now.FrontendSha | Select-Object -Unique) } catch { $found = @{ Why = "$($_.Exception.Message)." } }
    if ($found.Why) {
        if ($Action -ceq 'Check') { Write-Host "BACK would refuse: $($found.Why)" -ForegroundColor Yellow; exit 0 }
        Exit-Refused $found.Why
    }
    $to = $found.Record.Previous
    $from = $found.Record.Tag
    $pair = Get-PreviousPair $found.Record
    if ($pair.Why) {
        if ($Action -ceq 'Check') { Write-Host "BACK would refuse: $($pair.Why)" -ForegroundColor Yellow; exit 0 }
        Exit-Refused $pair.Why
    }
    Write-Host "BACK goes to $to, which $from replaced at $($found.Record.At.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host "  backend $($pair.Backend), frontend $($pair.Frontend) (from $($pair.From))"
    if ($Action -ceq 'Check') { exit 0 }

    if ($Reason.Trim().Length -lt 10) { $Reason = Read-Host 'Why are you going back? (at least 10 characters; recorded)' }
    if ($Reason.Trim().Length -lt 10) { Exit-Refused 'BACK needs a reason of at least 10 characters.' }
    if ((Read-Host "Put $to back in production? No gate is asked. y/n") -cne 'y') { Exit-Refused 'the answer was not y.' }
    $record = @{ event = 'back'; tag = $to; previous = $from; reason = $Reason; backend_digest = $pair.Backend; frontend_digest = $pair.Frontend; digests_from = $pair.From }
    try { Write-HandLedger $record } catch { Exit-Refused "the reason could not be written to $ledger ($($_.Exception.Message))." }
    $began = $true
    # The public health URL is told, not obeyed: going back to the broken
    # version because that URL is down would undo the BACK. Each service's own
    # health is the deploy tool's watch, and that is obeyed.
    $told = { $h = Test-StackDeploySmoke -Uri $target.Healthz
        if (-not $h.Ok) { Write-Host "  the public health URL does not answer: $($h.Detail)" -ForegroundColor Yellow }
        [pscustomobject]@{ Ok = $true; Detail = $h.Detail } }
    $done = Invoke-StackDeployRelease -Target $target -Sha $to -BackendDigest $pair.Backend -FrontendDigest $pair.Frontend -WayBack $now -Smoke $told
    $ended = $true
    $code = $(if ($done.Outcome -ceq 'held') { 0 } elseif ($done.Outcome -cin @('refused', 'busy', 'unreachable')) { 3 } else { 1 })
    try { Write-HandLedger @{ event = 'back_result'; tag = $to; previous = $from; outcome = $done.Outcome; kind = $done.Kind; detail = $done.Detail; steps = @($done.Steps) } }
    catch { Write-Host "The result could not be written to ${ledger}: $($_.Exception.Message)" -ForegroundColor Yellow }
    Write-Host "BACK: $($done.Outcome). $($done.Detail)" -ForegroundColor $(if ($code -eq 0) { 'Green' } else { 'Red' })
    if ($code -eq 0) {
        Send-BackRecord -Sha $to -From $from -Detail @{ action = 'back'; by = $env:USERNAME; previous = $from; forced = $false; reason = $Reason
            backend_digest = $pair.Backend; frontend_digest = $pair.Frontend }
    }
    exit $code
} finally {
    if ($began -and -not $ended) { Write-Host 'STOPPED BEFORE ITS END: the stack host finishes the call it is running. Run -Action Check until it is at rest, then decide.' -ForegroundColor Red }
    $env:MYKRONOS_DEPLOY_LOCK_TOKEN = $null
    if ($lock) { Exit-MykronosDeployLock $lock }
    foreach ($t in $AdminToken, $PerimeterToken) { if ($t) { $t.Dispose() } }
    $AdminToken = $null; $PerimeterToken = $null
}
