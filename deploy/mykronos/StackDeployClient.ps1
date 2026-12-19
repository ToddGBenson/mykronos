<#
.SYNOPSIS
    The MyKronos caller of the stack host's deploy tool (TheHub #63477, G9e).
    Dot-sourced by deploy.ps1 and Watch-AutoDeploy.ps1.

.DESCRIPTION
    WHERE A DEPLOY GOES. One setting, MykronosDeployTarget, in the operator's
    private config file (deploy/OperatorEndpoint.ps1's endpoints.psd1, never
    this public repository):

        local         (the default) this host's Docker, as every deploy has
                      run until now. Nothing here changes it.
        stack-deploy  the stack host. Nothing is pulled or started here:
                      deploy.ps1 -Fast asks the host's deploy tool, over ssh,
                      to check and deploy each service by digest.

    The target is read from the FILE only, never from the environment: an
    exported variable must not be able to move production. The ssh side is
    two more keys in the same file:

        MykronosStackDeployAlias  an alias in the ssh config of the account
                                  that runs the deploy. The host, the user,
                                  the key and the pinned known_hosts live in
                                  that ssh config, so this repository names
                                  none of them.
        MykronosStackDeploySsh    optional: the ssh client. Windows' own
                                  OpenSSH by default, the one that talks to
                                  the Windows ssh-agent.
        MykronosStackDeploySshConfig
                                  optional: the ssh config file that defines
                                  the alias (`ssh -F`), for an account whose
                                  profile holds none, such as the Auto Deploy
                                  task's own account. Absent: ssh's default,
                                  the account's own user config.

    THE GRAMMAR (the tool's forced command takes exactly this, and so does
    this client, before anything is sent):

        check  <svc> <hex64> <sha40>   every refusal check; pulls, changes nothing
        deploy <svc> <hex64> <sha40>   check, then the swap transaction
        status <svc>                   read-only: one STACK-STATUS line

    <svc> is mykronos-backend or mykronos-frontend and nothing else: the key
    this caller holds may name only those, and this client never asks for
    any other service. <hex64> is a bare digest (no `sha256:`), <sha40> the
    full commit. A rollback is a `deploy` of the previous pair.

    WHAT COMES BACK. `check` and `deploy` print exactly one line
      DEPLOY-RESULT {"v":1,"outcome":..,"svc":..,"digest":..,"sha":..,"step":..,"kind":..,...}
    and exit by outcome: 0 ok or noop, 2 bad input, 3 refused, 4 rolled_back,
    5 rollback_failed, 75 busy, 1 error. `status` prints one
      STACK-STATUS {"v":1,"svc":..,"pinned_digest":..,"running_digest":..,
                    "running_sha":..,"health":..,"busy":..,"last_id":..,"last_outcome":..}
    Anything else fails closed: no line, two lines, a line that does not
    parse, an exit code that is not its outcome's, or an ok that names
    another service, digest or commit. The tool's line is never echoed as
    it came: deploy.ps1's own DEPLOY-RESULT line is what the watcher reads,
    and a second line of that name could be read in its place.

    A DROPPED SESSION. The tool ignores hang-ups once its swap starts, so a
    `deploy` whose answer was lost may still be running, or may have
    finished either way. Its outcome is read back from `status` in the same
    run, once the host reports no transaction in progress: success only when
    the pin is the digest asked for AND the last outcome is ok or noop.

    THE RELEASE (Invoke-StackDeployRelease). Both services are checked first,
    so a refusal moves nothing. Then the backend is deployed, then the
    frontend. If the frontend fails, the backend goes back to the pair it ran
    before (the compensating switch-back), and the run is `switched_back`
    when that worked, `switch_back_failed` when it did not. After each
    service the public health URL must answer 200.

.NOTES
    ASCII only. Windows PowerShell 5.1 and pwsh 7 both parse it.
#>

. (Join-Path $PSScriptRoot '..\OperatorEndpoint.ps1')

# The two values MykronosDeployTarget takes.
$script:StackDeployTargets = @('local', 'stack-deploy')
# The services this caller's key may name (ADR 2.2): never another.
$script:StackDeployServices = @('mykronos-backend', 'mykronos-frontend')
$script:StackDeployVerbs = @('check', 'deploy', 'status')
# The production platform each target answers on (D-183: the ratchet's
# address is pinned here, not taken from a setting). The local one is
# deploy.ps1's -PlatformUrl default; the stack host's is the public name the
# platform is served on once it moves (already published by this repository).
$script:StackDeployLocalPlatformUrl = 'http://127.0.0.1:8100'
$script:StackDeployPlatformUrl = 'https://mykronos.toddbenson.net'
$script:StackDeployHealthz = 'https://mykronos.toddbenson.net/healthz'
$script:StackDeployDefaultSsh = 'C:\Windows\System32\OpenSSH\ssh.exe'
# The exit code each outcome is printed with (ADR 2.4).
$script:StackDeployExitCodes = @{ ok = 0; noop = 0; refused = 3; rolled_back = 4; rollback_failed = 5; busy = 75; error = 1 }
# A `deploy` after the first move waits out another transaction this long.
$script:StackDeployBusyTries = 20
$script:StackDeployBusyWaitSeconds = 30
# A lost answer is read back from `status` for at most this long: past the
# tool's own health wait and its 900-second watch.
$script:StackDeploySettleTries = 50
$script:StackDeploySettleWaitSeconds = 30

function Get-MykronosDeployTarget {
    <#
    .SYNOPSIS
      Where a MyKronos deploy goes: Kind local or stack-deploy, Remote, and
      for the stack host the ssh alias and client. Throws on anything it
      cannot read or does not know: the target decides where production
      runs, so a doubt is never "local".
    #>
    [CmdletBinding()]
    param([string]$Path = (Get-OperatorConfigPath))
    $data = @{}
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        try {
            $data = Import-PowerShellDataFile -LiteralPath $Path -ErrorAction Stop
        } catch {
            throw "The operator config $Path cannot be read: $($_.Exception.Message). The deploy target is unknown, so nothing deploys."
        }
    }
    $kind = ''
    if ($data.ContainsKey('MykronosDeployTarget')) { $kind = "$($data['MykronosDeployTarget'])".Trim() }
    if (-not $kind) { $kind = 'local' }
    if ($script:StackDeployTargets -cnotcontains $kind) {
        throw ("MykronosDeployTarget in $Path is '$kind'. It is 'local' (this host, the default) or " +
            "'stack-deploy' (the stack host's deploy tool); nothing deploys on a target this script does not know.")
    }
    if ($kind -ceq 'local') {
        return [pscustomobject]@{ Kind = 'local'; Remote = $false; Alias = $null; Ssh = $null; SshConfig = $null
            PlatformUrl = $script:StackDeployLocalPlatformUrl; Healthz = $null; Source = $Path }
    }
    $alias = ''
    if ($data.ContainsKey('MykronosStackDeployAlias')) { $alias = "$($data['MykronosStackDeployAlias'])".Trim() }
    # An alias, never an option or a user@host: one token ssh reads as the
    # destination, resolved by the ssh config of the account that runs this.
    if ($alias -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') {
        throw ("MykronosStackDeployAlias in $Path must be an ssh config alias (letters, digits, '.', '_', '-'; " +
            "no user@, no option, no space); the stack-deploy target needs one.")
    }
    $ssh = $script:StackDeployDefaultSsh
    if ($data.ContainsKey('MykronosStackDeploySsh') -and "$($data['MykronosStackDeploySsh'])".Trim()) {
        $ssh = "$($data['MykronosStackDeploySsh'])".Trim()
    }
    if ($ssh -match '[<>]' -or -not (Test-Path -LiteralPath $ssh -PathType Leaf)) {
        throw "The ssh client for the stack-deploy target ($ssh, from $Path or the default) does not exist."
    }
    $sshConfig = $null
    if ($data.ContainsKey('MykronosStackDeploySshConfig') -and "$($data['MykronosStackDeploySshConfig'])".Trim()) {
        $sshConfig = "$($data['MykronosStackDeploySshConfig'])".Trim()
        if ($sshConfig -match '[<>]' -or -not (Test-Path -LiteralPath $sshConfig -PathType Leaf)) {
            throw "MykronosStackDeploySshConfig in $Path ($sshConfig) is not an ssh config file that exists."
        }
    }
    return [pscustomobject]@{ Kind = 'stack-deploy'; Remote = $true; Alias = $alias; Ssh = $ssh; SshConfig = $sshConfig
        PlatformUrl = $script:StackDeployPlatformUrl; Healthz = $script:StackDeployHealthz; Source = $Path }
}

function ConvertTo-StackDeployHex {
    # A digest as the grammar takes it: 64 lower-case hex, the `sha256:`
    # prefix a verdict carries taken off. Anything else throws.
    param([AllowNull()][AllowEmptyString()][string]$Digest)
    $hex = "$Digest"
    if ($hex.StartsWith('sha256:')) { $hex = $hex.Substring(7) }
    if ($hex -cnotmatch '^[0-9a-f]{64}$') { throw "'$Digest' is not a sha256 digest (64 lower-case hex)." }
    return $hex
}

function New-StackDeployCommand {
    <#
    .SYNOPSIS
      The one command string sent over ssh, checked against the grammar
      first. Throws on anything the tool would refuse as bad input, so a
      malformed request never leaves this host.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure: builds a string.')]
    param(
        [Parameter(Mandatory = $true)][string]$Verb,
        [Parameter(Mandatory = $true)][string]$Service,
        [string]$Digest,
        [string]$Sha
    )
    if ($script:StackDeployVerbs -cnotcontains $Verb) { throw "'$Verb' is not a stack-deploy verb (check, deploy, status)." }
    if ($script:StackDeployServices -cnotcontains $Service) {
        throw "'$Service' is not a service this caller may name (mykronos-backend, mykronos-frontend)."
    }
    if ($Verb -ceq 'status') {
        if ($Digest -or $Sha) { throw 'status takes a service and nothing else.' }
        return "status $Service"
    }
    $hex = ConvertTo-StackDeployHex $Digest
    if ("$Sha" -cnotmatch '^[0-9a-f]{40}$') { throw "'$Sha' is not a full 40-character lower-case commit sha." }
    return "$Verb $Service $hex $Sha"
}

function New-StackDeployReply {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure constructor.')]
    param([string]$Verb, [string]$Service, [string]$Outcome, [string]$Kind, [string]$Step, [string]$Id,
        [int]$ExitCode, [AllowNull()][object]$Result, [string]$Detail, [bool]$Known)
    return [pscustomobject]@{ Verb = $Verb; Service = $Service; Outcome = $Outcome
        Kind = $(if ($Kind) { $Kind } else { $null }); Step = $(if ($Step) { $Step } else { $null })
        Id = $(if ($Id) { $Id } else { $null }); ExitCode = $ExitCode; Result = $Result; Detail = $Detail; Known = $Known }
}

function ConvertFrom-StackDeployReply {
    <#
    .SYNOPSIS
      PURE. What one ssh call answered. Known is $true only for a reply
      that keeps the contract; anything else is Outcome 'unknown' (for
      check and deploy) or 'error' (status), with a Detail that says why.
      ssh's own exit 255 is 'unreachable' for a read and 'unknown' for a
      deploy: the session may have dropped mid-transaction.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Verb,
        [Parameter(Mandatory = $true)][string]$Service,
        [string]$Digest,
        [string]$Sha,
        [int]$ExitCode,
        [AllowNull()][AllowEmptyCollection()][string[]]$Lines = @()
    )
    $marker = $(if ($Verb -ceq 'status') { 'STACK-STATUS' } else { 'DEPLOY-RESULT' })
    $lost = $(if ($Verb -ceq 'deploy') { 'unknown' } elseif ($Verb -ceq 'check') { 'unreachable' } else { 'error' })
    $no = { param([string]$Why, [string]$Outcome = $lost) New-StackDeployReply -Verb $Verb -Service $Service -Outcome $Outcome -ExitCode $ExitCode -Detail $Why -Known $false }
    if ($ExitCode -eq 255) { return (& $no "ssh could not reach the stack host, or the session dropped (exit 255)") }
    if ($ExitCode -eq 2) {
        return (New-StackDeployReply -Verb $Verb -Service $Service -Outcome 'refused' -Kind 'bad_input' -ExitCode 2 -Known $true `
                -Detail "the stack host refused '$Verb $Service' as bad input (exit 2) before anything was touched")
    }
    $found = @()
    foreach ($line in @($Lines)) {
        if ("$line" -match ('^' + $marker + ' (\{.*\})\s*$')) { $found += $Matches[1] }
    }
    if ($found.Count -ne 1) { return (& $no "$($found.Count) $marker lines, not exactly one (exit $ExitCode)") }
    try { $r = $found[0] | ConvertFrom-Json -ErrorAction Stop } catch { return (& $no "the $marker line is not JSON") }
    if ($null -eq $r -or "$($r.v)" -ne '1') { return (& $no "the $marker line is not version 1") }
    if ("$($r.svc)" -cne $Service) { return (& $no "the $marker line names '$($r.svc)', not $Service") }

    if ($Verb -ceq 'status') {
        if ($ExitCode -ne 0) { return (& $no "status exited $ExitCode") }
        return (New-StackDeployReply -Verb $Verb -Service $Service -Outcome 'ok' -ExitCode 0 -Result $r -Known $true -Detail 'status read')
    }
    $outcome = "$($r.outcome)"
    if (-not $script:StackDeployExitCodes.ContainsKey($outcome)) { return (& $no "outcome '$outcome' is not one the tool prints") }
    if ($script:StackDeployExitCodes[$outcome] -ne $ExitCode) {
        return (& $no "outcome '$outcome' came with exit $ExitCode, not $($script:StackDeployExitCodes[$outcome])")
    }
    if ($outcome -in @('ok', 'noop')) {
        # Bound to what was asked: an ok for another digest or commit is not
        # this deploy's ok.
        $gotHex = $null
        try { $gotHex = ConvertTo-StackDeployHex "$($r.digest)" } catch { $gotHex = $null }
        if ($gotHex -cne $Digest -or "$($r.sha)" -cne $Sha) {
            return (& $no "the $outcome names digest '$($r.digest)' and sha '$($r.sha)', not the ones asked for")
        }
    }
    if ($outcome -eq 'error') {
        return (New-StackDeployReply -Verb $Verb -Service $Service -Outcome $lost -Kind "$($r.kind)" -Step "$($r.step)" -Id "$($r.id)" `
                -ExitCode $ExitCode -Result $r -Known $false -Detail "the tool reported error at step '$($r.step)'")
    }
    $what = "$Verb $Service`: $outcome" + $(if ($r.step) { " at $($r.step)" } else { '' }) + $(if ($r.kind) { " ($($r.kind))" } else { '' })
    return (New-StackDeployReply -Verb $Verb -Service $Service -Outcome $outcome -Kind "$($r.kind)" -Step "$($r.step)" -Id "$($r.id)" `
            -ExitCode $ExitCode -Result $r -Known $true -Detail $what)
}

function Invoke-StackDeploy {
    <#
    .SYNOPSIS
      One ssh call to the stack host, parsed (ConvertFrom-StackDeployReply).
      Never throws for what the host or the network did; throws only on a
      request the grammar refuses, before anything is sent.
    #>
    param(
        [Parameter(Mandatory = $true)][object]$Target,
        [Parameter(Mandatory = $true)][string]$Verb,
        [Parameter(Mandatory = $true)][string]$Service,
        [string]$Digest,
        [string]$Sha
    )
    if (-not $Target.Remote) { throw 'Invoke-StackDeploy needs the stack-deploy target.' }
    $command = New-StackDeployCommand -Verb $Verb -Service $Service -Digest $Digest -Sha $Sha
    $hex = $(if ($Digest) { ConvertTo-StackDeployHex $Digest } else { $null })
    # BatchMode: never a prompt (the task runs unattended). StrictHostKeyChecking:
    # the host key is the pinned one or nothing. These override the ssh config.
    $sshArgs = @('-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ClearAllForwardings=yes',
        '-o', 'ConnectTimeout=20', '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=4', $Target.Alias, $command)
    if ($Target.SshConfig) { $sshArgs = @('-F', $Target.SshConfig) + $sshArgs }
    $ErrorActionPreference = 'Continue'
    $out = @()
    $err = @()
    $code = 255
    try {
        $all = & $Target.Ssh @sshArgs 2>&1
        $code = $LASTEXITCODE
        foreach ($item in @($all)) {
            if ($item -is [System.Management.Automation.ErrorRecord]) { $err += "$item" } else { $out += "$item" }
        }
    } catch {
        $err += $_.Exception.Message
        $code = 255
    }
    if ($null -eq $code) { $code = 255 }
    $reply = ConvertFrom-StackDeployReply -Verb $Verb -Service $Service -Digest $hex -Sha $Sha -ExitCode $code -Lines $out
    if (-not $reply.Known -and $err.Count) {
        # ssh's own complaint (a host key, a refused connection): no secret,
        # and the first line says most. The tool sends no stderr over ssh.
        $reply.Detail = "$($reply.Detail); ssh said: $($err[0])"
    }
    return $reply
}

function Get-StackDeployStatus {
    <#
    .SYNOPSIS
      `status <svc>`, read into Ok, RunningSha, PinnedHex, RunningHex,
      Health, Busy (the tool's transaction lock) and LastOutcome. Ok is
      $false when the reply broke the contract; the other fields are $null
      when the host did not report them.
    #>
    param([Parameter(Mandatory = $true)][object]$Target, [Parameter(Mandatory = $true)][string]$Service)
    $reply = Invoke-StackDeploy -Target $Target -Verb 'status' -Service $Service
    $read = [pscustomobject]@{ Ok = $false; Service = $Service; RunningSha = $null; PinnedHex = $null; RunningHex = $null
        Health = $null; Busy = $null; LastOutcome = $null; Detail = $reply.Detail }
    if (-not $reply.Known) { return $read }
    $s = $reply.Result
    $read.Ok = $true
    if ("$($s.running_sha)" -cmatch '^[0-9a-f]{40}$') { $read.RunningSha = "$($s.running_sha)" }
    foreach ($pair in @(@('PinnedHex', 'pinned_digest'), @('RunningHex', 'running_digest'))) {
        try { $read.($pair[0]) = ConvertTo-StackDeployHex "$($s.($pair[1]))" } catch { $read.($pair[0]) = $null }
    }
    if ($s.health) { $read.Health = "$($s.health)" }
    if ($s.busy -is [bool]) { $read.Busy = $s.busy }
    if ($s.last_outcome) { $read.LastOutcome = "$($s.last_outcome)" }
    $read.Detail = "$Service on the stack host: pinned $($read.PinnedHex), running $($read.RunningHex) ($($read.RunningSha)), $($read.Health)"
    return $read
}

function Get-StackDeployRunningSha {
    # The commit the service's running image is stamped with, from `status`,
    # or $null. What deploy.ps1 and the watcher read locally with docker.
    param([Parameter(Mandatory = $true)][object]$Target, [string]$Service = 'mykronos-backend', [switch]$Quiet)
    $s = Get-StackDeployStatus -Target $Target -Service $Service
    if (-not $s.Ok -and -not $Quiet) {
        Write-Host "Could not read $Service's running commit from the stack host: $($s.Detail)" -ForegroundColor Yellow
    }
    return $s.RunningSha
}

function Get-StackDeployWayBack {
    <#
    .SYNOPSIS
      The pair each service runs now, the way back for the release's
      switch-back: Backend and Frontend (sha256:<hex>), BackendHex,
      FrontendHex, BackendSha, FrontendSha. $null when either service's
      status cannot be read, has no stamp, or runs something other than its
      pin (drift: nothing then names a way back, and the tool would refuse).
    #>
    param([Parameter(Mandatory = $true)][object]$Target)
    $way = @{}
    foreach ($svc in $script:StackDeployServices) {
        $s = Get-StackDeployStatus -Target $Target -Service $svc
        if (-not $s.Ok -or -not $s.RunningSha -or -not $s.PinnedHex -or $s.PinnedHex -cne $s.RunningHex) { return $null }
        $way[$svc] = $s
    }
    $b = $way['mykronos-backend']
    $f = $way['mykronos-frontend']
    return [pscustomobject]@{ Backend = "sha256:$($b.PinnedHex)"; Frontend = "sha256:$($f.PinnedHex)"
        BackendHex = $b.PinnedHex; FrontendHex = $f.PinnedHex; BackendSha = $b.RunningSha; FrontendSha = $f.RunningSha }
}

function Get-StackDeployStackState {
    # What the watcher judges a finished deploy by (AutoDeploy.ps1's
    # Get-StackState), from `status`: each service's health, the backend's sha.
    param([Parameter(Mandatory = $true)][object]$Target)
    $b = Get-StackDeployStatus -Target $Target -Service 'mykronos-backend'
    $f = Get-StackDeployStatus -Target $Target -Service 'mykronos-frontend'
    return [pscustomobject]@{
        Backend  = $(if ($b.Ok -and $b.Health) { $b.Health } else { 'missing' })
        Frontend = $(if ($f.Ok -and $f.Health) { $f.Health } else { 'missing' })
        Sha      = $b.RunningSha
    }
}

function Test-StackDeploySmoke {
    # The public health URL, as anyone reaches the platform: 200 within three tries.
    param([string]$Uri = $script:StackDeployHealthz, [int]$Tries = 3)
    $why = $null
    for ($i = 0; $i -lt $Tries; $i++) {
        if ($i -gt 0) { Start-Sleep -Seconds 5 }
        try {
            $r = Invoke-WebRequest -Uri $Uri -UseBasicParsing -TimeoutSec 15
            if ([int]$r.StatusCode -eq 200) { return [pscustomobject]@{ Ok = $true; Detail = "$Uri 200" } }
            $why = "HTTP $([int]$r.StatusCode)"
        } catch {
            $why = $_.Exception.Message
        }
    }
    return [pscustomobject]@{ Ok = $false; Detail = "$Uri did not answer 200 in $Tries tries: $why" }
}

function Resolve-StackDeployUnknown {
    <#
    .SYNOPSIS
      A `deploy` whose answer was lost, read back from `status` once the host
      reports no transaction in progress. ok only when the pin is the digest
      asked for and the last outcome is ok or noop; rolled_back when the pin
      is still the one it replaced; unknown otherwise, or when it never
      settles within the bound.
    #>
    param([object]$Target, [string]$Service, [string]$WantHex, [string]$PriorHex, [object]$Lost)
    for ($i = 0; $i -lt $script:StackDeploySettleTries; $i++) {
        if ($i -gt 0) { Start-Sleep -Seconds $script:StackDeploySettleWaitSeconds }
        $s = Get-StackDeployStatus -Target $Target -Service $Service
        if (-not $s.Ok -or $s.Busy -ne $false) { continue }
        if ($s.PinnedHex -ceq $WantHex -and $s.RunningHex -ceq $WantHex -and $s.LastOutcome -in @('ok', 'noop')) {
            return (New-StackDeployReply -Verb 'deploy' -Service $Service -Outcome 'ok' -ExitCode $Lost.ExitCode -Known $true `
                    -Detail "deploy $Service`: the answer was lost ($($Lost.Detail)); status shows it ok on the digest asked for")
        }
        if ($PriorHex -and $s.PinnedHex -ceq $PriorHex) {
            return (New-StackDeployReply -Verb 'deploy' -Service $Service -Outcome 'rolled_back' -Kind 'lost_answer' -ExitCode $Lost.ExitCode -Known $true `
                    -Detail "deploy $Service`: the answer was lost ($($Lost.Detail)); status shows the previous pin, last outcome $($s.LastOutcome)")
        }
        return (New-StackDeployReply -Verb 'deploy' -Service $Service -Outcome 'unknown' -ExitCode $Lost.ExitCode -Known $false `
                -Detail "deploy $Service`: the answer was lost ($($Lost.Detail)); status shows pin $($s.PinnedHex), neither the digest asked for nor the previous one")
    }
    return (New-StackDeployReply -Verb 'deploy' -Service $Service -Outcome 'unknown' -ExitCode $Lost.ExitCode -Known $false `
            -Detail "deploy $Service`: the answer was lost ($($Lost.Detail)) and status did not settle in $($script:StackDeploySettleTries) reads")
}

function Invoke-StackDeploySwap {
    # One `deploy`: another transaction's lock is waited out when -WaitBusy,
    # and a lost answer is read back from `status`.
    param([object]$Target, [string]$Service, [string]$Hex, [string]$Sha, [string]$PriorHex, [switch]$WaitBusy)
    $tries = $(if ($WaitBusy) { $script:StackDeployBusyTries } else { 1 })
    $r = $null
    for ($i = 0; $i -lt $tries; $i++) {
        if ($i -gt 0) { Start-Sleep -Seconds $script:StackDeployBusyWaitSeconds }
        $r = Invoke-StackDeploy -Target $Target -Verb 'deploy' -Service $Service -Digest $Hex -Sha $Sha
        if ($r.Outcome -ne 'busy') { break }
    }
    if ($r.Outcome -eq 'unknown') { $r = Resolve-StackDeployUnknown -Target $Target -Service $Service -WantHex $Hex -PriorHex $PriorHex -Lost $r }
    return $r
}

function Invoke-StackDeployRelease {
    <#
    .SYNOPSIS
      Checks both services, deploys the backend, then the frontend, with the
      compensating switch-back. Returns Outcome, Kind, Detail, SwitchBackOk
      and Steps (every call's verb, service, outcome, kind, step and id):
        refused | busy | unreachable  before anything moved (a pre-move refusal)
        held                          both deployed and the health URL answers
        switched_back                 something failed; both services are back
                                      on the pairs they ran before
        switch_back_failed            something failed and the way back did not
                                      complete: a person is needed
    #>
    param(
        [Parameter(Mandatory = $true)][object]$Target,
        [Parameter(Mandatory = $true)][string]$Sha,
        [Parameter(Mandatory = $true)][string]$BackendDigest,
        [Parameter(Mandatory = $true)][string]$FrontendDigest,
        [Parameter(Mandatory = $true)][object]$WayBack,
        [scriptblock]$Smoke = $null
    )
    if (-not $Smoke) { $Smoke = { Test-StackDeploySmoke -Uri $Target.Healthz } }
    $steps = New-Object System.Collections.Generic.List[object]
    $note = {
        param($r)
        $steps.Add([pscustomobject]@{ verb = $r.Verb; svc = $r.Service; outcome = $r.Outcome; kind = $r.Kind; step = $r.Step; id = $r.Id; exit = $r.ExitCode })
        Write-Host "  stack-deploy $($r.Verb) $($r.Service): $($r.Outcome)$(if ($r.Kind) { " ($($r.Kind))" })" -ForegroundColor DarkGray
    }
    $done = {
        param([string]$Outcome, [string]$Kind, [string]$Detail, [AllowNull()][object]$BackOk = $null)
        [pscustomobject]@{ Outcome = $Outcome; Kind = $(if ($Kind) { $Kind } else { $null }); Detail = $Detail; SwitchBackOk = $BackOk; Steps = $steps.ToArray() }
    }
    $want = [ordered]@{
        'mykronos-backend'  = @{ Hex = (ConvertTo-StackDeployHex $BackendDigest); PriorHex = $WayBack.BackendHex; PriorSha = $WayBack.BackendSha }
        'mykronos-frontend' = @{ Hex = (ConvertTo-StackDeployHex $FrontendDigest); PriorHex = $WayBack.FrontendHex; PriorSha = $WayBack.FrontendSha }
    }
    # Puts back what moved, newest first: the frontend (when it was deployed),
    # then the backend. Returns $null when every service is back, else why not.
    $back = {
        param([string[]]$Moved)
        $failed = @()
        foreach ($svc in @($Moved)) {
            $p = $want[$svc]
            $r = Invoke-StackDeploySwap -Target $Target -Service $svc -Hex $p.PriorHex -Sha $p.PriorSha -PriorHex $want[$svc].Hex -WaitBusy
            & $note $r
            if ($r.Outcome -notin @('ok', 'noop')) { $failed += "$svc back to $($p.PriorSha.Substring(0, 12)): $($r.Detail)" }
        }
        if ($failed.Count) { return ($failed -join '; ') }
        return $null
    }

    # 1. Every refusal check, both services, before anything moves.
    foreach ($svc in $want.Keys) {
        $r = Invoke-StackDeploy -Target $Target -Verb 'check' -Service $svc -Digest $want[$svc].Hex -Sha $Sha
        & $note $r
        if ($r.Outcome -in @('ok', 'noop')) { continue }
        $pre = $(if ($r.Outcome -in @('refused', 'busy')) { $r.Outcome } else { 'unreachable' })
        return (& $done $pre "$svc`:$(if ($r.Kind) { $r.Kind } else { $r.Outcome })" "check $svc`: $($r.Detail). Nothing was deployed.")
    }

    # 2. The backend.
    $svc = 'mykronos-backend'
    $r = Invoke-StackDeploySwap -Target $Target -Service $svc -Hex $want[$svc].Hex -Sha $Sha -PriorHex $want[$svc].PriorHex
    & $note $r
    switch ($r.Outcome) {
        { $_ -in @('ok', 'noop') } { break }
        { $_ -in @('refused', 'busy') } {
            return (& $done $r.Outcome "backend:$(if ($r.Kind) { $r.Kind } else { $r.Outcome })" "deploy $svc`: $($r.Detail). Nothing was deployed.")
        }
        'rolled_back' {
            return (& $done 'switched_back' "backend:$(if ($r.Kind) { $r.Kind } else { $r.Step })" "deploy $svc`: $($r.Detail); the tool put the previous backend back" $true)
        }
        default {
            return (& $done 'switch_back_failed' "backend:$($r.Outcome)" "deploy $svc`: $($r.Detail)" $false)
        }
    }
    $health = & $Smoke
    if (-not $health.Ok) {
        $why = & $back @('mykronos-backend')
        if ($why) { return (& $done 'switch_back_failed' 'smoke' "after the backend: $($health.Detail); the switch-back failed: $why" $false) }
        return (& $done 'switched_back' 'smoke' "after the backend: $($health.Detail); the backend is back on its previous pair" $true)
    }

    # 3. The frontend. Another transaction's lock is waited out here: the
    #    backend has moved, so giving up now would leave the two apart.
    $svc = 'mykronos-frontend'
    $r = Invoke-StackDeploySwap -Target $Target -Service $svc -Hex $want[$svc].Hex -Sha $Sha -PriorHex $want[$svc].PriorHex -WaitBusy
    & $note $r
    if ($r.Outcome -in @('ok', 'noop')) {
        $health = & $Smoke
        if ($health.Ok) { return (& $done 'held' $null "both services run $($Sha.Substring(0, 12)); $($health.Detail)") }
        $why = & $back @('mykronos-frontend', 'mykronos-backend')
        if ($why) { return (& $done 'switch_back_failed' 'smoke' "after the frontend: $($health.Detail); the switch-back failed: $why" $false) }
        return (& $done 'switched_back' 'smoke' "after the frontend: $($health.Detail); both services are back on their previous pairs" $true)
    }
    # The frontend did not deploy. When the tool says where it is (refused,
    # busy, rolled back), it is on its previous pair; otherwise nobody knows.
    $frontendBack = ($r.Outcome -in @('refused', 'busy', 'rolled_back'))
    $kind = "frontend:$(if ($r.Kind) { $r.Kind } elseif ($r.Step) { $r.Step } else { $r.Outcome })"
    $why = & $back @('mykronos-backend')
    if ($why -or -not $frontendBack) {
        $parts = @("deploy mykronos-frontend: $($r.Detail)")
        if (-not $frontendBack) { $parts += 'the frontend is in no state the tool reported' }
        if ($why) { $parts += "the backend switch-back failed: $why" } else { $parts += 'the backend is back on its previous pair' }
        return (& $done 'switch_back_failed' $kind ($parts -join '; ') $false)
    }
    return (& $done 'switched_back' $kind "deploy mykronos-frontend: $($r.Detail); the backend is back on its previous pair" $true)
}
