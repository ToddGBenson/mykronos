<#
.SYNOPSIS
    Settle the deploy ratchet's creep ledger on the commit that runs now
    (TheHub #63619, D-183 and D-185). Deploys nothing.

.DESCRIPTION
    The platform adds up the score rises that deploys shipped and measures
    them from the last CONFIRMED commit. Only a recorded question (POST, the
    admin token) moves that commit forward. On the stack-deploy target the
    unattended caller asks the read-only GET, so nothing moves it: the range
    it has to measure grows with every deploy, and once the old commit can no
    longer be measured every deploy is refused `evaluation_failed`.

    This asks the recorded question about the running commit itself
    (commit = deployed = running) and reads the confirmed commit back.

    WHAT "ACCEPTED CREEP" SHOWS. The GET already counts what a settle would
    store, so the number is normally the SAME before and after. The proof is
    `confirmed_sha`, which moves to the running commit.

    WHAT IT CANNOT DO. It does not lower the accepted creep, and it cannot
    help once the answer is `evaluation_failed`: the recorded question needs
    the same measurement. Only D-183 point 15's reset does then.

    THE LATCH. A recorded question is also a measurement: with a score below
    No-Go it sets the latch (D-183), if it is not set yet, and nothing takes
    that back. It is shown before and after, and said before the y.

    THE ADMIN TOKEN comes as a SecureString from the caller (-AccessToken) or
    is typed here, hidden. It is never a plain parameter, an environment
    variable or a file, and is never printed. .NET cannot wipe a string: the
    copy a web call needs lives in this process until it ends, so the caller
    runs this in a process that ends.

    EXIT CODES
      0   the confirmed commit is the running one (settled now, or already)
      2   this backend does not report the confirmed commit, so nobody can
          read whether it is settled (after a settle: the question was recorded)
      3   nothing was recorded (refused, not answered, or answered no)
      4   the recorded question got no usable answer, or the commit did not
          move: read it again with -Check
      5   -Check only: the confirmed commit is NOT the running one
      75  another deploy holds the lock

.PARAMETER Check
    Reads and shows; records nothing and takes no lock. Any credential that
    may read the gate will do (a viewer or an agent token).

.PARAMETER DryRun
    Contacts nothing and asks for no credential: says what would be asked.

.NOTES
    ASCII only. Windows PowerShell 5.1 and pwsh 7.
#>
[CmdletBinding()]
param(
    [switch]$Check,
    [switch]$DryRun,
    [securestring]$AccessToken
)
$ErrorActionPreference = 'Stop'
$DebugPreference = 'SilentlyContinue'   # pwsh -Debug prints a web call's headers
. (Join-Path $PSScriptRoot 'StackDeployClient.ps1')
. (Join-Path $PSScriptRoot 'DeployLock.ps1')

$repo = 'ToddGBenson/mykronos'
$url = (Get-MykronosDeployTarget).PlatformUrl
$nobody = '0' * 40   # a commit nothing scored: its answer still names the running one

function Invoke-GateQuestion([string]$Method, [string]$Commit, [string]$Deployed) {
    # The answer, or an object whose `unanswered` says why there is none. The
    # route stops itself after 45 seconds and answers a 503.
    $q = "repo=$([uri]::EscapeDataString($repo))&commit=$Commit"
    if ($Deployed) { $q += "&deployed=$Deployed" }
    try {
        $a = Invoke-RestMethod -Method $Method -Uri "$url/api/oracle/deploy-gate?$q" -TimeoutSec 90 `
            -Headers @{ Authorization = "Bearer $([Net.NetworkCredential]::new('', $AccessToken).Password)" }
    } catch {
        return [pscustomobject]@{ unanswered = $_.Exception.Message }
    }
    $names = @($a.PSObject.Properties.Name)
    if ($names -notcontains 'reasons' -or $names -notcontains 'deployed_sha') {
        return [pscustomobject]@{ unanswered = 'it answered, but not with a ratchet verdict' }
    }
    return $a
}
function Get-Confirmed($Answer) {
    if (@($Answer.PSObject.Properties.Name) -notcontains 'confirmed_sha') { return 'not reported by this backend' }
    if (-not $Answer.confirmed_sha) { return 'none yet' }
    return "$($Answer.confirmed_sha)"
}
function Get-LatchText($Answer) {
    if ($null -eq $Answer.latch) { return 'not reported' }
    if ($Answer.latch.latched) { return "set since $($Answer.latch.latched_at)" }
    return 'not set'
}
function Show-Answer([string]$When, $Answer) {
    Write-Host "$When"
    Write-Host "  confirmed commit  $(Get-Confirmed $Answer)"
    Write-Host "  accepted creep    $($Answer.accepted_creep) of $($Answer.tolerance)"
    Write-Host "  score             $($Answer.candidate_score) (No-Go from $($Answer.no_go_threshold))"
    Write-Host "  latch             $(Get-LatchText $Answer)"
    foreach ($r in @($Answer.reasons)) { Write-Host "  [$($r.code)] $($r.message)" }
}

if ($DryRun) {
    Write-Host "DRY RUN: nothing was contacted and no credential was asked for. A run would, at $url for ${repo}:"
    Write-Host '  1. GET the deploy gate, to learn the running commit, the confirmed commit and the accepted creep'
    Write-Host '  2. show them and ask y/n'
    Write-Host '  3. POST the same question with commit = deployed = the running commit, with the admin token'
    Write-Host '  4. GET it again and compare the confirmed commit. Nothing is deployed.'
    exit 0
}
if (-not $AccessToken) {
    $AccessToken = Read-Host -AsSecureString -Prompt $(if ($Check) { 'A MyKronos token that may read (hidden)' } else { 'MyKronos admin token (hidden)' })
}
if (-not $AccessToken -or $AccessToken.Length -eq 0) { Write-Host 'No token was given. Nothing was asked.'; exit 3 }

$lock = $null
$code = 3
try {
    if (-not $Check) {
        # The one lock: a commit that changes while it is being confirmed
        # would be confirmed wrongly.
        $lock = Enter-MykronosDeployLock -Holder 'Settle-DeployCreep.ps1'
        if (-not $lock.Acquired) {
            Write-Host "Another MyKronos deploy holds $($lock.Path) ($(Format-MykronosDeployLockOwner $lock.Owner)). Nothing was asked."
            Write-Host ("If it still runs, wait. To see that: Get-Process -Id $(if ($lock.Owner.pid) { $lock.Owner.pid } else { '<the pid in owner.json>' }) (no such process, or one " +
                'that started after that time: that run is over). A run that was stopped can have left a deploy halfway: read what runs first, then delete that folder and run this again.')
            exit 75
        }
    }
    $first = Invoke-GateQuestion 'Get' $nobody
    if ($first.unanswered) { Write-Host "COULD NOT ASK $url - $($first.unanswered). Nothing was recorded."; exit 3 }
    $running = "$($first.deployed_sha)"
    if ($running -cnotmatch '^[0-9a-f]{40}$') { Write-Host "The backend names no full running commit ('$running'). Nothing was recorded."; exit 3 }
    Write-Host "Running commit: $running"

    $before = Invoke-GateQuestion 'Get' $running $running
    if ($before.unanswered) { Write-Host "COULD NOT ASK about $running - $($before.unanswered). Nothing was recorded."; exit 3 }
    Show-Answer 'Before:' $before
    $codes = @($before.reasons | ForEach-Object { $_.code })
    if ($codes -contains 'no_decision') {
        Write-Host "THE RUNNING COMMIT HAS NO RECORDED DECISION: the gate never scored $running, so what runs was not judged. Nothing was recorded."
        exit 3
    }
    if ($codes -contains 'evaluation_failed') {
        Write-Host ("THE GATE COULD NOT EVALUATE. The confirmed commit may no longer be measurable, and a settle needs the same " +
            'measurement, so it cannot help. Read the backend log for this error id first; the way out is the reset in D-183 point 15. Nothing was recorded.')
        exit 3
    }
    if ("$($before.deployed_sha)" -cne $running) { Write-Host "The running commit changed to $($before.deployed_sha) meanwhile. Nothing was recorded."; exit 3 }
    if ((Get-Confirmed $before) -ceq $running) { Write-Host 'The confirmed commit IS the running one: nothing to settle.'; exit 0 }
    $reports = @($before.PSObject.Properties.Name) -contains 'confirmed_sha'
    if ($Check -and -not $reports) { Write-Host 'CHECK: this backend does not report the confirmed commit, so this cannot say whether it is settled. Deploy a backend that reports it, then run -Check again.'; exit 2 }
    if ($Check) { Write-Host 'CHECK: NOT SETTLED. The confirmed commit is not the running one; a settle would move it there. Nothing was recorded.'; exit 5 }

    $latchBefore = Get-LatchText $before
    if ($latchBefore -ceq 'not set' -and $null -ne $before.candidate_score -and [double]$before.candidate_score -lt [double]$before.no_go_threshold) {
        Write-Host ("THIS CAN ALSO SET THE LATCH: the score is below No-Go ($($before.no_go_threshold)), and the platform then records for good that this " +
            'repository has been there (D-183). Since D-185 the latch alone refuses no deploy.') -ForegroundColor Yellow
    }
    if ((Read-Host "Record $running as the confirmed commit? Nothing is deployed. y/n") -cne 'y') { Write-Host 'Not recorded.'; exit 3 }
    # From here a stop (Ctrl+C too) can leave the question asked and unread.
    $code = 4
    $said = Invoke-GateQuestion 'Post' $running $running
    # Its accepted creep is filled only once the ledger was settled: an answer
    # without it (evaluation_failed, no usable baseline) recorded nothing.
    $recorded = (-not $said.unanswered -and $null -ne $said.accepted_creep)
    if ($said.unanswered) {
        Write-Host "THE RECORDED QUESTION GOT NO ANSWER: $($said.unanswered). It may have been recorded; reading back."
    } elseif (-not $recorded) {
        Write-Host 'NOTHING WAS RECORDED. The gate answered the recorded question with:' -ForegroundColor Red
        foreach ($r in @($said.reasons)) { Write-Host "  [$($r.code)] $($r.message)" }
    }
    $after = Invoke-GateQuestion 'Get' $running $running
    if ($after.unanswered) { Write-Host "It could not be read back: $($after.unanswered). Run this again with -Check."; exit 4 }
    Show-Answer 'After:' $after
    Write-Host "Accepted creep $($before.accepted_creep) -> $($after.accepted_creep) (the same number is normal). Confirmed $(Get-Confirmed $before) -> $(Get-Confirmed $after)."
    $latchAfter = Get-LatchText $after
    if ($latchBefore -ceq 'not set' -and $latchAfter -clike 'set since*') { Write-Host "THE LATCH IS NOW SET ($latchAfter)." -ForegroundColor Yellow }
    if ((Get-Confirmed $after) -ceq $running) {
        $code = 0
        Write-Host 'SETTLED: the confirmed commit is the running one.' -ForegroundColor Green
    } elseif ($recorded -and @($after.PSObject.Properties.Name) -notcontains 'confirmed_sha') {
        $code = 2
        Write-Host 'RECORDED, NOT READ BACK: this backend is too old to report the confirmed commit. Next: deploy a backend that reports it, then run this with -Check.' -ForegroundColor Yellow
    } else {
        Write-Host 'NOT SETTLED: the confirmed commit is not shown to be the running one. Next: run this with -Check; if it says evaluation_failed, read the backend log for its error id (D-183 point 15).' -ForegroundColor Red
    }
    $line = @{ event = 'settle'; ok = ($code -eq 0); running = $running; confirmed_before = (Get-Confirmed $before); confirmed_after = (Get-Confirmed $after)
        accepted_before = $before.accepted_creep; accepted_after = $after.accepted_creep; latch_before = $latchBefore; latch_after = $latchAfter; asked = $url; user = $env:USERNAME; host = $env:COMPUTERNAME
        at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    try {
        Add-Content -LiteralPath (Join-Path $PSScriptRoot 'deploy-risk-log.jsonl') -Value ($line | ConvertTo-Json -Compress)
    } catch {
        Write-Host "The local ledger line could not be written: $($_.Exception.Message). The platform holds the record." -ForegroundColor Yellow
    }
    exit $code
} finally {
    if ($lock) { Exit-MykronosDeployLock $lock }
    if ($AccessToken) { $AccessToken.Dispose() }
    $AccessToken = $null
}
