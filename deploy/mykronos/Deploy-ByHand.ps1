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
    (Get-ForceBlocker, deploy.ps1); deploy.ps1 itself asks for its token,
    every time, and for a second y.

    BACK asks MyKronos nothing, so it works while MyKronos is down. It puts
    back the pair that ran immediately before, and only when that can be
    shown: the stack host keeps its newest call on each service, whoever made
    it, and every deploy and BACK here (and the task's) writes down which call
    was the newest before it and which ones it made. When those do not join
    up, somebody deployed or checked at the host's own console, or on another
    record, and BACK refuses. So does the first BACK on a new host. The
    digests must be on this host's signed ledger line or in CI's publish
    record. It goes back once: what a BACK replaced is not a way back. The
    reason is written down before anything moves. WHAT IT CANNOT SEE: a pin
    edited by hand at the host and put back again; no call records that.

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
    its own. Without it BACK refuses after a deploy by the task, and it
    refuses when the file is there and cannot be read.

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
$services = @('mykronos-backend', 'mykronos-frontend')
$wayOut = 'Ways out: ship a commit forward with -Action Deploy, if MyKronos answers; else the stack host''s own console, with the same deploy tool (TheHub, docs/runbooks/stack-deploy.md).'

function Exit-Refused([string]$Why) { Write-Host "REFUSED: $Why Nothing was deployed." -ForegroundColor Red; exit 3 }
function Read-CallerValue([string]$Name) {
    # BACK goes on without the caller's file: it then has no signed pair.
    try { $f = Get-StackDeployCallerFile -Target $target } catch { return $null }
    foreach ($l in @(Get-Content -LiteralPath $f)) { if ("$l" -cmatch "^$Name=(.*)$") { return $Matches[1].Trim() } }
    return $null
}
function Get-DeployRecord {
    # What was sent to the stack host and is on record, by this PC or by the
    # task, oldest first. Before: what each service ran, and the host's newest
    # call on it, read just before. Calls: what was sent. A line of another
    # target does not count.
    $all = @()
    $sent = @{}
    if (Test-Path -LiteralPath $ledger) {
        foreach ($l in @(Get-Content -LiteralPath $ledger)) {
            if (-not "$l".Trim()) { continue }
            try { $e = $l | ConvertFrom-Json } catch { throw 'a line of deploy-risk-log.jsonl is not JSON' }
            if ("$($e.event)" -ceq 'stack_call') {
                if (-not $sent["$($e.nonce)"]) { $sent["$($e.nonce)"] = @{} }
                $sent["$($e.nonce)"][[int]$e.n] = $e   # the answer takes the place of `sent`
            } elseif ("$($e.event)" -cin @('deploying', 'back') -and "$($e.target)" -ceq $target.Kind) {
                $all += [pscustomobject]@{ At = ([datetimeoffset]$e.at).UtcDateTime; Tag = "$($e.tag)"; Previous = "$($e.previous)"; IsBack = ($e.event -ceq 'back')
                    Before = $e.before; Calls = @(); Line = $e }
            }
        }
    }
    foreach ($r in $all) { if ($sent["$($r.Line.nonce)"]) { $r.Calls = @($sent["$($r.Line.nonce)"].Values | Sort-Object { [int]$_.n }) } }
    if ($taskFile) {
        $text = ''
        try { $text = [IO.File]::ReadAllText($taskFile) } catch {
            $inner = $_.Exception.GetBaseException()
            if ($inner -isnot [IO.FileNotFoundException] -and $inner -isnot [IO.DirectoryNotFoundException]) { throw "the task's record $taskFile cannot be read ($($inner.GetType().Name))" }
        }
        if ($text.Trim()) {
            # The inner brackets: Windows PowerShell 5.1 hands an array on as one object.
            try { $tried = @(($text | ConvertFrom-Json)) } catch { throw "the task's record $taskFile is not JSON" }
            foreach ($e in $tried) {
                foreach ($sentThen in @($e.releases | Where-Object { $_ })) {
                    $all += [pscustomobject]@{ At = ([datetimeoffset]$e.at).UtcDateTime; Tag = "$($e.sha)"; Previous = "$($e.previous)"; IsBack = $false
                        Before = $sentThen.before; Calls = @($sentThen.steps); Line = $null }
                }
            }
        }
    }
    return @($all | Sort-Object At)
}
function Test-SentThen([string]$Id, $SentAt) {
    # The host names a call by its own clock. Within five minutes of when this
    # was sent it is that call: a deploy that holds is watched for 15, so
    # nobody's deploy fits in between and is over.
    $t = [datetimeoffset]::MinValue
    if ($Id -cnotmatch '^(\d{8}T\d{6}Z)-' -or -not [datetimeoffset]::TryParseExact($Matches[1], "yyyyMMdd'T'HHmmss'Z'", [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal', [ref]$t)) { return $false }
    return [Math]::Abs(($t - [datetimeoffset]$SentAt).TotalSeconds) -le 300
}
function Test-ThatCall($Call, $Last) {
    # Is the host's newest call this one? By its id. A call whose answer never
    # came has none: then by what was sent, and when.
    if ($Call.id) { return "$($Call.id)" -ceq "$($Last.id)" }
    return ("$($Call.verb)" -ceq "$($Last.verb)" -and "$($Call.digest)" -ceq "$($Last.digest)" -and (Test-SentThen $Last.id $Call.sent_at))
}
function Find-WayBack([object[]]$Records, $Now) {
    # WHAT RAN IMMEDIATELY BEFORE, or Why nothing shows it. $Now is what
    # `status` says of each service: digest, sha and the host's newest call.
    # The one record that fits made the newest call, or, on a service it did
    # not reach, found it there. A record that moved nothing leads to the one
    # before it.
    $left = @($Records)
    while ($true) {
        $fits = @($left | Where-Object {
                $r = $_
                $made = @($services | Where-Object { $s = $_; @($r.Calls | Where-Object { $_.svc -ceq $s -and (Test-ThatCall $_ $Now.$s.last) }).Count })
                $made.Count -and -not @($services | Where-Object { $made -cnotcontains $_ -and "$($r.Before.$_.last.id)" -cne "$($Now.$_.last.id)" }).Count
            })
        if ($fits.Count -ne 1) {
            return @{ Why = "the newest call on the stack host (backend $($Now.'mykronos-backend'.last.id), frontend $($Now.'mykronos-frontend'.last.id)) is on no record read here. " +
                "It was made at that host's own console, or by the task$(if (-not $taskFile) { ' (-TaskState names its record)' }), or before this record began, so nothing shows what ran immediately before." }
        }
        $r = $fits[0]
        $left = @($left | Where-Object { $_ -ne $r })
        $new = @{}
        $moved = @()
        foreach ($s in $services) {
            $was = "$($r.Before.$s.digest)"
            $mine = @($r.Calls | Where-Object { $_.svc -ceq $s })
            $new[$s] = $(if ($mine.Count) { "$($mine[0].digest)" })
            foreach ($c in @($mine | Where-Object { $_.verb -ceq 'deploy' -and $_.outcome -cin @('ok', 'noop') })) {
                if ($(if ($c.prior) { $c.prior -cne $was -and $c.prior -cne $new[$s] } else { -not (Test-SentThen $c.id $c.sent_at) })) {
                    return @{ Why = "something else was deployed on $s while $($r.Tag) was going out." }
                }
            }
            if ("$($Now.$s.digest)" -ceq $was) { continue }
            if ("$($Now.$s.digest)" -cne $new[$s]) { return @{ Why = "$s runs a digest that no call on record sent: it was changed by hand at the stack host." } }
            $moved += $s
        }
        if (-not $moved.Count) { $Now = $r.Before; continue }
        if ($r.IsBack) {
            if (-not @($services | Where-Object { "$($Now.$_.digest)" -cne $new[$_] }).Count) { return @{ Why = "what runs ($($r.Tag)) was put there by a BACK, and it goes back once." } }
            # Stopped halfway: finish it.
            return @{ To = $r.Tag; From = $r.Previous; At = $r.At; Backend = $new['mykronos-backend']; Frontend = $new['mykronos-frontend'] }
        }
        $b = $r.Before.'mykronos-backend'
        $f = $r.Before.'mykronos-frontend'
        if ("$($b.sha)" -cne "$($f.sha)") { return @{ Why = "the deploy of $($r.Tag) replaced two different commits (backend $($b.sha), frontend $($f.sha)), not a pair." } }
        return @{ To = "$($b.sha)"; From = $r.Tag; At = $r.At; Backend = "$($b.digest)"; Frontend = "$($f.digest)" }
    }
}
function Get-PairSource([object[]]$Records, [hashtable]$Pair) {
    # Who vouches that these digests are that commit: a line this host signed,
    # or CI's publish record. An unsigned line never does. $null when nobody.
    $want = "$($Pair.To) sha256:$($Pair.Backend) sha256:$($Pair.Frontend)"
    $key = Read-CallerValue 'MYKRONOS_LEDGER_KEY'
    foreach ($e in @($Records | ForEach-Object { $_.Line } | Where-Object { $_.pair_mac })) {
        if ($key -and "$($e.previous) $($e.switch_back_backend) $($e.switch_back_frontend)" -ceq $want -and
            (Get-LedgerMac -Key $key -Text (Get-PairMacText -Entry $e)) -ceq "$($e.pair_mac)") { return "this host's signed ledger line" }
    }
    . (Join-Path $PSScriptRoot 'DeployVerdict.ps1')
    $p = Get-PublishedDigest -Sha $Pair.To
    if ($p.State -ceq 'clean' -and "$($Pair.To) $($p.Backend) $($p.Frontend)" -ceq $want) { return "CI's publish record ($($p.Build))" }
    return $null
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
if ($Force -and $AdminToken) { Exit-Refused '-Force takes no token from a caller: deploy.ps1 asks you for it each time.' }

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
if ($Action -cne 'Check' -and -not (Test-PersonCanAnswer)) { Exit-Refused 'the input is redirected, so nobody can be asked here. Run it in a console of your own.' }

$lock = $null
$began = $false
$ended = $false
$code = 3
try {
    if ($Action -cne 'Check') {
        $lock = Enter-MykronosDeployLock -Holder "Deploy-ByHand.ps1 -Action $Action"
        if (-not $lock.Acquired) {
            Write-Host "Another MyKronos deploy holds $($lock.Path) ($(Format-MykronosDeployLockOwner $lock.Owner)). Nothing was asked." -ForegroundColor Red
            Write-Host ("If it still runs, wait. To see that: Get-Process -Id $(if ($lock.Owner.pid) { $lock.Owner.pid } else { '<the pid in its owner.json>' }) (no such process, or one that " +
                'started after that time: that run is over). Then look at what it left behind (-Action Check), delete that folder, and run this again.') -ForegroundColor Red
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
        Exit-Refused ("the stack host is not at rest: $($why.Kind). $($why.Detail). " + $(if ($why.Kind -ceq 'busy') { 'Run -Action Check until it is.' }
                else { 'Its deploy tool refuses until that is settled at its own console (TheHub, docs/runbooks/stack-deploy.md).' }))
    }
    Write-Host "Runs now: backend $($now.BackendSha), frontend $($now.FrontendSha)$(if ($now.BackendSha -cne $now.FrontendSha) { ' - SPLIT' })"

    if ($Action -ceq 'Deploy') {
        if ($Force -and $Reason.Trim().Length -lt 10) { $Reason = Read-Host 'Why does this ship although it is refused? (at least 10 characters; recorded)' }
        if ($Force -and $Reason.Trim().Length -lt 10) { Exit-Refused 'a forced deploy needs a reason of at least 10 characters.' }
        $a = @{ Tag = $Tag; Fast = $true }
        if ($PerimeterToken) { $a['PerimeterToken'] = $PerimeterToken }
        if ($Force) { $a['Force'] = $true; $a['ForceReason'] = $Reason } else {
            if (-not $AdminToken) { $AdminToken = Read-Host -AsSecureString -Prompt 'MyKronos admin token (hidden)' }
            if (-not $AdminToken -or $AdminToken.Length -eq 0) { Exit-Refused 'no admin token was given.' }
            $a['AdminToken'] = $AdminToken
        }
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

    $pair = @{}
    $source = $null
    try {
        $records = @(Get-DeployRecord)
        $pair = Find-WayBack -Records $records -Now $now.Before
        if (-not $pair.Why) { $source = Get-PairSource -Records $records -Pair $pair }
        if (-not $pair.Why -and -not $source) { $pair.Why = "$($pair.To) ran before, but neither a signed line of this host nor CI's publish record names its digests." }
    } catch { $pair = @{ Why = "$($_.Exception.Message)." } }
    if ($pair.Why) {
        if ($Action -ceq 'Check') { Write-Host "BACK would refuse: $($pair.Why) $wayOut" -ForegroundColor Yellow; exit 0 }
        Exit-Refused "$($pair.Why) $wayOut"
    }
    $to = $pair.To
    $from = $pair.From
    Write-Host "BACK goes to $to, which $from replaced at $($pair.At.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host "  backend $($pair.Backend), frontend $($pair.Frontend) (from $source)"
    if ($Action -ceq 'Check') { exit 0 }

    if ($Reason.Trim().Length -lt 10) { $Reason = Read-Host 'Why are you going back? (at least 10 characters; recorded)' }
    if ($Reason.Trim().Length -lt 10) { Exit-Refused 'BACK needs a reason of at least 10 characters.' }
    if ((Read-Host "Put $to back in production? No gate is asked. y/n") -cne 'y') { Exit-Refused 'the answer was not y.' }
    $still = Get-StackDeployWayBack -Target $target
    if (-not $still -or (ConvertTo-Json $still.Before -Depth 5 -Compress) -cne (ConvertTo-Json $now.Before -Depth 5 -Compress)) {
        Exit-Refused 'something was deployed or checked on the stack host while you were asked. Run this again.'
    }
    $nonce = [guid]::NewGuid().ToString('N')
    $record = @{ event = 'back'; target = $target.Kind; tag = $to; previous = $from; nonce = $nonce; reason = $Reason; before = $now.Before
        backend_digest = $pair.Backend; frontend_digest = $pair.Frontend; digests_from = $source }
    try { Write-HandLedger $record } catch { Exit-Refused "the reason could not be written to $ledger ($($_.Exception.Message))." }
    $began = $true
    # The public health URL is told, not obeyed: going back to the broken
    # version because that URL is down would undo the BACK. Each service's own
    # health is the deploy tool's watch, and that is obeyed.
    $told = { $h = Test-StackDeploySmoke -Uri $target.Healthz
        if (-not $h.Ok) { Write-Host "  the public health URL does not answer: $($h.Detail)" -ForegroundColor Yellow }
        [pscustomobject]@{ Ok = $true; Detail = $h.Detail } }
    # A line that cannot be written stops no call: the next BACK then refuses.
    $keep = { param($sent) $sent['event'] = 'stack_call'; $sent['tag'] = $to; $sent['nonce'] = $nonce
        try { Write-HandLedger $sent } catch { Write-Host "  not written to ${ledger}: $($_.Exception.Message)" -ForegroundColor Yellow } }
    $done = Invoke-StackDeployRelease -Target $target -Sha $to -BackendDigest $pair.Backend -FrontendDigest $pair.Frontend -WayBack $now -Smoke $told -OnCall $keep
    $ended = $true
    $code = $(if ($done.Outcome -ceq 'held') { 0 } elseif ($done.Outcome -cin @('refused', 'busy', 'unreachable')) { 3 } else { 1 })
    try { Write-HandLedger @{ event = 'back_result'; target = $target.Kind; tag = $to; previous = $from; outcome = $done.Outcome; kind = $done.Kind; detail = $done.Detail; steps = @($done.Steps) } }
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
