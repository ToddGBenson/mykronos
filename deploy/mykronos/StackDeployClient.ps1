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
        MykronosStackDeployCallerFile
                                  the few values this caller needs of its own
                                  (below): a file only the account that
                                  deploys can read.

    THE CALLER'S OWN FILE (Get-StackDeployCallerFile). The backend's settings
    file left with the backend, so on this target deploy.ps1 and Auto Deploy
    read backend/.env never. What they need is here, NAME=value lines, the
    least credential each call takes, and nothing else is accepted:

        MYKRONOS_VIEWER_TOKEN     reads the deploy ratchet and a commit's risk
                                  decision. It can write nothing.
        MYKRONOS_LEDGER_KEY       64 lower-case hex, random: signs this host's
                                  own `deploying` ledger line. It opens nothing
                                  on the platform.
        MYKRONOS_DEPLOY_RECORDER  optional: the script that tells the backlog
                                  what shipped, as backend/.env names it.

    The admin token is refused if it is found there: the task that reads the
    file runs unattended. Two things need that token and so are not done from
    here: recording an allowed score rise in the platform's creep ledger
    (ConvertTo-UnrecordedRatchet: a deploy with a rise is refused instead)
    and writing the release notes.

    IF THE LEDGER KEY CHANGES, lines signed with the old one no longer
    verify. Only `-Restore` verifies a line, and it is refused on this
    target, so no deploy here depends on an old line. A line this target
    wrote never verifies on the local target either: a `-Restore` there after
    a move back refuses (restore_refused) instead of acting on it.

    THE GRAMMAR (the tool's forced command takes exactly this, and so does
    this client, before anything is sent):

        check  <svc> <hex64> <sha40>   every refusal check; pulls, changes nothing
        deploy <svc> <hex64> <sha40>   check, then the swap transaction
        status <svc>                   read-only: one STACK-STATUS line

    <svc> is mykronos-backend or mykronos-frontend and nothing else: the key
    this caller holds may name only those, and this client never asks for
    any other service. <hex64> is a bare digest (no `sha256:`), <sha40> the
    full commit. A rollback is a `deploy` of the previous pair.

    WHAT COMES BACK. The one source of truth is TheHub's deploy-tool/ and its
    runbook (docs/runbooks/stack-deploy.md); this reads that and nothing else.
    `check` and `deploy` print exactly one line
      DEPLOY-RESULT {"v":1,"id":..,"outcome":..,"svc":..,"digest":..,"sha":..,"prior_digest":..,"step":..,"kind":..,...}
    and exit by outcome: 0 ok or noop, 3 refused (2 when it is not in the
    grammar), 4 rolled_back, 5 rollback_failed, 75 busy, 1 error. `status`
    prints one
      STACK-STATUS {"v":1,"id":..,"svc":..,"pinned_digest":..,"running_digest":..,"running_sha":..,"running_dirty":..,
                    "health":..,"drift":..,"busy":..,"in_progress":{..}|null,"last":{"id":..,"verb":..,"outcome":..,"digest":..,"sha":..,..}|null}
    Digests are bare hex. The forced command and the root wrapper in front of
    the tool answer with a DEPLOY-RESULT line of their own when the tool never
    ran (step `ssh` or `wrapper`; id, svc and digests null; timings {}), for a
    `status` too. Three things follow, and each was wrong here once:
      - whether a call is running is `busy` and only `busy`: in_progress can
        be null while it is true, and a status that failed has it null, which
        is "not known", never idle;
      - `last` is the service's last CHECK or deploy, so it is this deploy's
        only when its verb, digest and sha are the ones that were sent;
      - a line without a key this reads is not read at all.
    Anything else fails closed: no line, two lines, a line that does not
    parse, an exit code that is not its outcome's, or an answer that names
    another service, digest or commit. The tool's line is never echoed as it
    came: deploy.ps1's own DEPLOY-RESULT line is what the watcher reads, and
    a second line of that name could be read in its place.

    A DROPPED SESSION. The tool ignores hang-ups once its swap starts, so a
    `deploy` whose answer was lost may still be running, or may have finished
    either way. Its end is read back from `status` in the same run
    (Resolve-StackDeployUnknown), and is success only when the host is idle,
    its `last` is this deploy and says ok or noop, and the service is pinned
    to and running the digest and commit asked for.

    THE RELEASE (Invoke-StackDeployRelease). Both services are checked first,
    so a refusal moves nothing. Then the backend is deployed, then the
    frontend. If the frontend fails, the backend goes back to the pair it ran
    before (the compensating switch-back), and the run is `switched_back`
    when that worked, `switch_back_failed` when it did not. After each
    service the public health URL must answer 200. Nothing is moved on a
    guess: when nobody can say which frontend runs, or someone else replaced
    a digest mid-watch, the run stops there and a person is needed.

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
# The exit code each outcome is printed with; refused is also 2 (the grammar).
$script:StackDeployExitCodes = @{ ok = 0; noop = 0; refused = 3; rolled_back = 4; rollback_failed = 5; busy = 75; error = 1 }
# The keys this client reads. A line without one of them is not read.
$script:StackDeployResultKeys = @('v', 'id', 'outcome', 'svc', 'digest', 'sha', 'prior_digest', 'step', 'kind')
$script:StackDeployStatusKeys = @('v', 'id', 'svc', 'pinned_digest', 'running_digest', 'running_sha', 'running_dirty',
    'health', 'drift', 'busy', 'in_progress', 'last')
# The wrapper's two errors that can come after the tool started.
$script:StackDeployEndedKinds = @('docker_client_ended', 'wrapper_ended')
# Another `status` holds the wrapper's one container name for a second or two.
$script:StackDeployStatusTries = 5
$script:StackDeployStatusWaitSeconds = 3
# A `deploy` after the first move waits out another call this long: 30
# minutes, a TheHub deploy with its dump and its watch.
$script:StackDeployBusyTries = 60
$script:StackDeployBusyWaitSeconds = 30
# A lost answer is read back from `status` for at most this long: 55 minutes,
# past the tool's own worst case for a service (compose up 600 s, health 90 s,
# the watch 900 s, a rollback's 690 s: 38 minutes; its image is already there).
$script:StackDeploySettleTries = 110
$script:StackDeploySettleWaitSeconds = 30
# How many idle reads in a row must agree before "no record of it" is believed.
$script:StackDeployIdleReads = 3
# What the caller's own file may hold, and must.
$script:StackDeployCallerKeys = @('MYKRONOS_VIEWER_TOKEN', 'MYKRONOS_LEDGER_KEY', 'MYKRONOS_DEPLOY_RECORDER')
$script:StackDeployCallerNeeds = @{ MYKRONOS_VIEWER_TOKEN = '^\S{8,}$'; MYKRONOS_LEDGER_KEY = '^[0-9a-f]{64}$' }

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
        return [pscustomobject]@{ Kind = 'local'; Remote = $false; Alias = $null; Ssh = $null; SshConfig = $null; CallerFile = $null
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
    # Read here, judged by Get-StackDeployCallerFile: a refusal of its own.
    $callerFile = $(if ($data.ContainsKey('MykronosStackDeployCallerFile')) { "$($data['MykronosStackDeployCallerFile'])".Trim() } else { '' })
    return [pscustomobject]@{ Kind = 'stack-deploy'; Remote = $true; Alias = $alias; Ssh = $ssh; SshConfig = $sshConfig; CallerFile = $callerFile
        PlatformUrl = $script:StackDeployPlatformUrl; Healthz = $script:StackDeployHealthz; Source = $Path }
}

function Get-StackDeployCallerFile {
    <#
    .SYNOPSIS
      The path of the caller's own file (see the header), once it is there,
      readable and holds exactly what it may. Throws on any doubt, naming the
      setting or the value's NAME and never a value.
    #>
    param([Parameter(Mandatory = $true)][object]$Target)
    $path = "$($Target.CallerFile)"
    if (-not $path) {
        throw ("MykronosStackDeployCallerFile is not set in $($Target.Source). The stack-deploy target reads its own values " +
            "from the file it names (MYKRONOS_VIEWER_TOKEN, MYKRONOS_LEDGER_KEY), never from backend/.env.")
    }
    if ($path -match '[<>]' -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "The file MykronosStackDeployCallerFile names in $($Target.Source) does not exist, or this account may not see it."
    }
    try {
        $lines = @(Get-Content -LiteralPath $path -ErrorAction Stop)
    } catch {
        throw "The file MykronosStackDeployCallerFile names in $($Target.Source) cannot be read by this account ($($_.Exception.GetType().Name))."
    }
    $found = @{}
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = "$($lines[$i])"
        if (-not $line.Trim() -or $line.TrimStart().StartsWith('#')) { continue }
        # No part of the line is printed, not even what stands where a name
        # would: a padded secret pasted alone (ABC234==) looks like one.
        $isPair = $line -cmatch '^([A-Z][A-Z0-9_]*)=(.*)$'
        if (-not $isPair -or $script:StackDeployCallerKeys -cnotcontains $Matches[1]) {
            throw ("Line $($i + 1) of the caller's own file is not NAME=value with a NAME it may hold: " +
                "$($script:StackDeployCallerKeys -join ', ') and nothing else (no admin token: an unattended deploy is not given " +
                "a credential it does not need).")
        }
        $name = $Matches[1]
        $value = $Matches[2].Trim()
        if ($found.ContainsKey($name)) { throw "The caller's own file names $name twice." }
        $found[$name] = $value
    }
    foreach ($name in @($script:StackDeployCallerNeeds.Keys | Sort-Object)) {
        if (-not $found.ContainsKey($name) -or $found[$name] -cnotmatch $script:StackDeployCallerNeeds[$name]) {
            throw "The caller's own file has no usable $name$(if ($name -ceq 'MYKRONOS_LEDGER_KEY') { ' (64 lower-case hex)' })."
        }
    }
    return $path
}

function ConvertTo-UnrecordedRatchet {
    <#
    .SYNOPSIS
      PURE. The deploy ratchet's answer, as a caller that cannot record may
      read it. The platform lets deploys raise the score by a small total and
      adds up what each one spent (D-183, D-185), but only when it is asked
      with the admin token's POST. Asked with the viewer token's GET it
      judges the same and writes nothing, so after a deploy that lowered the
      score each later one could spend that total again. An allow is
      therefore kept only when the score does not rise at all (D-185,
      operator decision 2026-12-31): for that case the two answers are the
      same whatever the ledger says. Any rise, or a score that is not there,
      is a refusal (`rise_unrecorded`). Every refusal passes through
      unchanged.
    #>
    param([AllowNull()][object]$Answer)
    if ($null -eq $Answer -or $Answer.allow -isnot [bool] -or -not $Answer.allow) { return $Answer }
    $from = $Answer.baseline_score
    $to = $Answer.candidate_score
    $why = $null
    if ($null -eq $from -or $null -eq $to -or $from -is [string] -or $to -is [string]) {
        $why = 'the answer carries no pair of scores to show that the score does not rise'
    } elseif ([double]$to -gt [double]$from) {
        $why = "the score rises from $from to $to"
    }
    if (-not $why) { return $Answer }
    $copy = $Answer | Select-Object -Property *
    $copy.allow = $false
    $copy.verdict = 'refuse'
    $copy.reasons = @($Answer.reasons) + @([pscustomobject]@{ code = 'rise_unrecorded'
            message = "The platform would allow this within its tolerance, but ${why}, and the stack-deploy target holds no credential " +
            'that records a rise in the creep ledger, so it spends none of the tolerance. A person ships it with Deploy-ByHand.ps1.' })
    return $copy
}

function Get-LedgerMac {
    # HMAC-SHA256 of a ledger line's load-bearing fields, keyed with this
    # host's platform token (D-183 restore) or, on the stack-deploy target,
    # the caller's own MYKRONOS_LEDGER_KEY (TheHub #63477). Lower-case hex.
    param([string]$Key, [string]$Text)
    $hmac = [System.Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($Key))
    try {
        $bytes = $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
        return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
    } finally {
        $hmac.Dispose()
    }
}

function Test-PersonCanAnswer {
    # [TheHub #63619] Whether a person can be asked here. Read-Host also reads
    # a pipe or a file, and a y that was written beforehand is nobody's y.
    return (-not [Console]::IsInputRedirected)
}

function Get-PairMacText {
    # What pair_mac signs (TheHub #63619): the pair a deploy replaced. A text
    # of its own, so it can never verify as the restore line's MAC.
    param([Parameter(Mandatory = $true)][object]$Entry)
    return "pair|$($Entry.tag)|$($Entry.previous)|$($Entry.switch_back_backend)|$($Entry.switch_back_frontend)|$($Entry.nonce)"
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
      PURE. What one ssh call answered. Known is $true only for a reply that
      keeps the contract AND says where the service is. Outcome is the tool's
      own, except:
        error        nothing was started or changed (a layer in front of the
                     tool stopped it, or it could not open its log)
        superseded   the tool's `error` / superseded: someone else's digest runs
        unknown      a deploy whose end is not known: ask `status`
        unreachable  a check or status that was not answered
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Verb,
        [Parameter(Mandatory = $true)][string]$Service,
        [string]$Digest,
        [string]$Sha,
        [int]$ExitCode,
        [AllowNull()][AllowEmptyCollection()][string[]]$Lines = @()
    )
    $lost = $(if ($Verb -ceq 'deploy') { 'unknown' } else { 'unreachable' })
    $no = { param([string]$Why, [string]$Kind) New-StackDeployReply -Verb $Verb -Service $Service -Outcome $lost -Kind $Kind -ExitCode $ExitCode -Detail $Why -Known $false }
    if ($ExitCode -eq 255) { return (& $no "ssh could not reach the stack host, or the session dropped (exit 255)") }
    $markers = @()
    $bodies = @()
    foreach ($line in @($Lines)) {
        if ("$line" -cmatch '^(DEPLOY-RESULT|STACK-STATUS) (\{.*\})\s*$') { $markers += $Matches[1]; $bodies += $Matches[2] }
    }
    if ($bodies.Count -ne 1) { return (& $no "$($bodies.Count) result lines, not exactly one (exit $ExitCode)") }
    $marker = $markers[0]
    try { $r = $bodies[0] | ConvertFrom-Json -ErrorAction Stop } catch { return (& $no "the $marker line is not JSON") }
    if ($null -eq $r -or "$($r.v)" -ne '1') { return (& $no "the $marker line is not version 1") }
    # Every key this client reads must BE there: a key the host never sent
    # must not read as null (this client was once written for other names).
    $need = $(if ($marker -ceq 'STACK-STATUS') { $script:StackDeployStatusKeys } else { $script:StackDeployResultKeys })
    $missing = @($need | Where-Object { @($r.PSObject.Properties.Name) -cnotcontains $_ })
    if ($missing.Count) { return (& $no "the $marker line has no '$($missing -join "', '")'") }

    if ($marker -ceq 'STACK-STATUS') {
        if ($Verb -cne 'status') { return (& $no "a STACK-STATUS line answered $Verb") }
        if ("$($r.svc)" -cne $Service) { return (& $no "the STACK-STATUS line names '$($r.svc)', not $Service") }
        # A status that failed on the host answers with every value null:
        # `busy` null is "not known", never idle.
        if ($ExitCode -ne 0 -or $r.busy -isnot [bool]) { return (& $no "the host's status failed (exit $ExitCode): nothing it reports is known, busy included" 'status_failed') }
        return (New-StackDeployReply -Verb $Verb -Service $Service -Outcome 'ok' -ExitCode 0 -Id "$($r.id)" -Result $r -Known $true -Detail 'status read')
    }

    # DEPLOY-RESULT. The layers in front of the tool know no service, digest
    # or commit: null there is their line, and can only say that nothing ran.
    $outcome = "$($r.outcome)"
    $kind = "$($r.kind)"
    $ended = ($outcome -ceq 'error' -and $script:StackDeployEndedKinds -ccontains $kind)
    if (-not $script:StackDeployExitCodes.ContainsKey($outcome)) { return (& $no "outcome '$outcome' is not one the tool prints") }
    $exits = @($script:StackDeployExitCodes[$outcome]) + $(if ($outcome -ceq 'refused') { @(2) } else { @() })
    # Those two kinds keep whatever non-zero code the docker client ended with.
    if ($exits -notcontains $ExitCode -and -not ($ended -and $ExitCode -ne 0)) {
        return (& $no "outcome '$outcome' came with exit $ExitCode, not $($exits -join ' or ')")
    }
    if ($null -eq $r.svc) {
        if ($outcome -cnotin @('refused', 'busy', 'error')) { return (& $no "the $outcome names no service") }
    } elseif ("$($r.svc)" -cne $Service) {
        return (& $no "the DEPLOY-RESULT line names '$($r.svc)', not $Service")
    }
    if ($Verb -cne 'status' -and ($null -ne $r.digest -or $null -ne $r.sha -or $outcome -cnotin @('refused', 'busy', 'error'))) {
        # Bound to what was asked: an answer about another digest or commit is
        # not this call's.
        $gotHex = $null
        try { $gotHex = ConvertTo-StackDeployHex "$($r.digest)" } catch { $gotHex = $null }
        if ($gotHex -cne $Digest -or "$($r.sha)" -cne $Sha) {
            return (& $no "the $outcome names digest '$($r.digest)' and sha '$($r.sha)', not the ones asked for")
        }
    }
    $known = $true
    if ($Verb -ceq 'status') {
        # A status answers with this line only when it could not run.
        if ($outcome -cnotin @('refused', 'busy', 'error')) { return (& $no "a DEPLOY-RESULT '$outcome' answered status") }
    } elseif ($Verb -ceq 'deploy' -and $outcome -ceq 'error') {
        if ($kind -ceq 'superseded') { $outcome = 'superseded' }
        elseif ($ended -or ("$($r.step)" -cnotin @('wrapper', 'ssh') -and $kind -cne 'log_unwritable')) { $outcome = 'unknown'; $known = $false }
    }
    $what = "$Verb $Service`: $outcome" + $(if ($r.step) { " at $($r.step)" } else { '' }) + $(if ($kind) { " ($kind)" } else { '' })
    return (New-StackDeployReply -Verb $Verb -Service $Service -Outcome $outcome -Kind $kind -Step "$($r.step)" -Id "$($r.id)" `
            -ExitCode $ExitCode -Result $r -Known $known -Detail $what)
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
      `status <svc>`, read into Ok, RunningSha, PinnedHex, RunningHex, Health,
      Drift, Busy, InProgress and Last (Id, Verb, Outcome, Digest, Sha, Step,
      Kind). Busy is the host's one lock and comes from `busy` alone. When Ok
      is $false every one of them is $null, Kind and Detail say why, and
      nothing may be read as idle.
      Another status holding the wrapper's one container name (75) is asked
      again a few times.
    #>
    param([Parameter(Mandatory = $true)][object]$Target, [Parameter(Mandatory = $true)][string]$Service)
    $reply = $null
    for ($i = 0; $i -lt $script:StackDeployStatusTries; $i++) {
        if ($i -gt 0) { Start-Sleep -Seconds $script:StackDeployStatusWaitSeconds }
        $reply = Invoke-StackDeploy -Target $Target -Verb 'status' -Service $Service
        if ($reply.Outcome -cne 'busy') { break }
    }
    $read = [pscustomobject]@{ Ok = $false; Service = $Service; RunningSha = $null; PinnedHex = $null; RunningHex = $null
        Health = $null; Drift = $null; Busy = $null; InProgress = $null; Last = $null; Kind = $reply.Kind; Detail = $reply.Detail }
    if (-not $reply.Known -or $reply.Outcome -cne 'ok') { return $read }
    $s = $reply.Result
    $read.Ok = $true
    if ("$($s.running_sha)" -cmatch '^[0-9a-f]{40}$') { $read.RunningSha = "$($s.running_sha)" }
    if ("$($s.pinned_digest)" -cmatch '^[0-9a-f]{64}$') { $read.PinnedHex = "$($s.pinned_digest)" }
    if ("$($s.running_digest)" -cmatch '^[0-9a-f]{64}$') { $read.RunningHex = "$($s.running_digest)" }
    if ($s.health) { $read.Health = "$($s.health)" }
    if ($s.drift -is [bool]) { $read.Drift = $s.drift }
    $read.Busy = $s.busy
    $read.InProgress = $s.in_progress
    if ($null -ne $s.last) {
        $read.Last = [pscustomobject]@{ Id = "$($s.last.id)"; Verb = "$($s.last.verb)"; Outcome = "$($s.last.outcome)"
            Digest = "$($s.last.digest)"; Sha = "$($s.last.sha)"; Step = "$($s.last.step)"; Kind = "$($s.last.kind)" }
    }
    $read.Detail = "$Service on the stack host: pinned $($read.PinnedHex), running $($read.RunningHex) ($($read.RunningSha)), " +
        "$($read.Health)$(if ($read.Drift -ne $false) { ', drift' })$(if ($read.Busy) { ', busy' })"
    return $read
}

function Test-StackDeployOnPin {
    # The service runs exactly what is pinned, and that is $Hex (and $Sha when
    # it is known): the only state that is a finished one.
    param([object]$Status, [AllowNull()][AllowEmptyString()][string]$Hex, [AllowNull()][AllowEmptyString()][string]$Sha)
    return ($Status.Ok -and $Status.Drift -eq $false -and $Hex -and $Status.PinnedHex -ceq $Hex -and $Status.RunningHex -ceq $Hex -and
        (-not $Sha -or $Status.RunningSha -ceq $Sha))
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
      FrontendHex, BackendSha, FrontendSha, and Before: per service its
      digest, sha and `last` (the id, verb and digest of the host's newest
      call there, whoever made it), which goes into the ledger so that a later
      BACK can tell what ran immediately before. $null when there is none, and
      then -Why (a hashtable) is given Kind and Detail:
        unread    a status that could not be read
        busy      the host runs a call now, so what it reports is mid-swap
        drift     a service runs something other than its pin (the tool
                  would refuse, and nothing names a way back)
        no_stamp  a running image without a commit
    #>
    param([Parameter(Mandatory = $true)][object]$Target, [hashtable]$Why = @{})
    $way = @{}
    foreach ($svc in $script:StackDeployServices) {
        $s = Get-StackDeployStatus -Target $Target -Service $svc
        $Why['Detail'] = $s.Detail
        $Why['Kind'] = $(if (-not $s.Ok) { 'unread' }
            elseif ($s.Busy) { 'busy' }
            elseif (-not (Test-StackDeployOnPin -Status $s -Hex $s.PinnedHex)) { 'drift' }
            elseif (-not $s.RunningSha) { 'no_stamp' } else { $null })
        if ($Why['Kind']) { return $null }
        $way[$svc] = $s
    }
    $before = [ordered]@{}
    foreach ($svc in $script:StackDeployServices) {
        $s = $way[$svc]
        $before[$svc] = [ordered]@{ digest = $s.PinnedHex; sha = $s.RunningSha
            last = $(if ($s.Last) { [ordered]@{ id = $s.Last.Id; verb = $s.Last.Verb; digest = $s.Last.Digest } }) }
    }
    $b = $way['mykronos-backend']
    $f = $way['mykronos-frontend']
    return [pscustomobject]@{ Backend = "sha256:$($b.PinnedHex)"; Frontend = "sha256:$($f.PinnedHex)"
        BackendHex = $b.PinnedHex; FrontendHex = $f.PinnedHex; BackendSha = $b.RunningSha; FrontendSha = $f.RunningSha
        Before = $before }
}

function Get-StackDeployStackState {
    # What the watcher judges the stack by (AutoDeploy.ps1's Get-StackState),
    # from `status`: each service's health and each one's commit. A release is
    # two calls here, so the backend's commit alone says nothing about the
    # frontend's: a run cut off between them leaves the two apart.
    # A digest that is still being watched is healthy and may be rolled back a
    # minute later, so health counts only when the host is idle on its pin.
    param([Parameter(Mandatory = $true)][object]$Target)
    $read = @{}
    foreach ($svc in $script:StackDeployServices) {
        $s = Get-StackDeployStatus -Target $Target -Service $svc
        $read[$svc] = [pscustomobject]@{ Sha = $s.RunningSha
            Health = $(if (-not $s.Ok) { 'unread' } elseif ($s.Busy) { 'busy' } elseif ($s.Drift -ne $false) { 'drift' }
                elseif ($s.Health) { $s.Health } else { 'missing' }) }
    }
    return [pscustomobject]@{ Backend = $read['mykronos-backend'].Health; Frontend = $read['mykronos-frontend'].Health
        Sha = $read['mykronos-backend'].Sha; FrontendSha = $read['mykronos-frontend'].Sha }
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
      A `deploy` whose answer was lost, read back from `status`. Only an idle
      host is read (`busy` false; not in_progress, and never a status that
      failed), and only a `last` that IS this deploy (the verb, the digest and
      the commit that were sent: a `check` overwrites `last` too) is its
      outcome, and then only when the service is where that outcome says:
        ok or noop    -> ok, pinned and running what was asked for
        rolled_back, refused, error -> the same, on the pair it replaced
        rollback_failed, superseded -> the same, wherever it is
      With no record of this deploy, an idle host still on the old pair never
      ran it (`error`, not_started). Everything else is unknown.

      ONE IDLE READ DECIDES NOTHING unless it is such a match: the host may
      not have started the call yet, and `status` reads the pin before it
      tests the lock, so one read can mix before and after. The rest needs
      the same answer StackDeployIdleReads times in a row.
    #>
    param([object]$Target, [string]$Service, [string]$WantHex, [string]$WantSha, [string]$PriorHex, [object]$Lost)
    $say = {
        param([string]$Outcome, [string]$Kind, [bool]$Known, [string]$Why)
        New-StackDeployReply -Verb 'deploy' -Service $Service -Outcome $Outcome -Kind $Kind -Id $(if ($mine) { $last.Id }) -ExitCode $Lost.ExitCode -Known $Known `
            -Detail "deploy $Service`: the answer was lost ($($Lost.Detail)); $Why"
    }
    $same = 0
    $seen = $null
    for ($i = 0; $i -lt $script:StackDeploySettleTries; $i++) {
        if ($i -gt 0) { Start-Sleep -Seconds $script:StackDeploySettleWaitSeconds }
        $s = Get-StackDeployStatus -Target $Target -Service $Service
        if (-not $s.Ok -or $s.Busy -ne $false) { $same = 0; $seen = $null; continue }
        $onWant = Test-StackDeployOnPin -Status $s -Hex $WantHex -Sha $WantSha
        $onPrior = Test-StackDeployOnPin -Status $s -Hex $PriorHex
        $last = $s.Last
        $mine = ($last -and $last.Verb -ceq 'deploy' -and $last.Digest -ceq $WantHex -and $last.Sha -ceq $WantSha)
        if ($mine) {
            $as = $(if ($last.Kind -ceq 'superseded') { 'superseded' } else { $last.Outcome })
            if ($as -cin @('ok', 'noop') -and $onWant) { return (& $say 'ok' '' $true "status shows it $as, pinned and running") }
            if ($as -cin @('rolled_back', 'refused', 'error') -and $onPrior) {
                return (& $say $as $last.Kind $true "status shows it $as ($($last.Kind)), on the previous pair")
            }
            if ($as -cin @('rollback_failed', 'superseded')) { return (& $say $as $last.Kind $true "status shows it $as ($($last.Kind)): $($s.Detail)") }
        }
        $now = "$($s.PinnedHex)|$($s.RunningHex)|$(if ($last) { $last.Id })"
        if ($now -cne $seen) { $seen = $now; $same = 0 }
        $same++
        if ($same -lt $script:StackDeployIdleReads) { continue }
        if (-not $mine -and $onPrior) {
            return (& $say 'error' 'not_started' $true "the host is idle on the previous pair and has no record of this deploy")
        }
        return (& $say 'unknown' '' $false ("the host is idle and its last call " +
                "($(if ($last) { "$($last.Verb) of $($last.Digest.Substring(0, [Math]::Min(12, $last.Digest.Length))): $($last.Outcome)" } else { 'none' })) " +
                "does not say how this one ended. $($s.Detail)$(if ($s.Drift -ne $false) { ': the tool was stopped mid-deploy, or someone else changed the service' })"))
    }
    return (& $say 'unknown' '' $false "status did not settle in $($script:StackDeploySettleTries) reads")
}

function Invoke-StackDeploySwap {
    # One `deploy`: another call's lock is waited out when -WaitBusy, and a
    # lost answer is read back from `status`.
    param([object]$Target, [string]$Service, [string]$Hex, [string]$Sha, [string]$PriorHex, [switch]$WaitBusy)
    $tries = $(if ($WaitBusy) { $script:StackDeployBusyTries } else { 1 })
    $r = $null
    for ($i = 0; $i -lt $tries; $i++) {
        if ($i -gt 0) { Start-Sleep -Seconds $script:StackDeployBusyWaitSeconds }
        $r = Invoke-StackDeploy -Target $Target -Verb 'deploy' -Service $Service -Digest $Hex -Sha $Sha
        if ($r.Outcome -ne 'busy') { break }
    }
    if ($r.Outcome -eq 'unknown') {
        $r = Resolve-StackDeployUnknown -Target $Target -Service $Service -WantHex $Hex -WantSha $Sha -PriorHex $PriorHex -Lost $r
    }
    return $r
}

function Invoke-StackDeployRelease {
    <#
    .SYNOPSIS
      Checks both services, deploys the backend, then the frontend, with the
      compensating switch-back. Returns Outcome, Kind, Detail, SwitchBackOk
      and Steps (every call: when it was sent, verb, service, digest, outcome,
      kind, step, id, and the digest the host says it replaced). -OnCall is
      given each of them twice, before it is sent (outcome `sent`) and once it
      is answered: a run that is cut off has still written down what it sent.
        refused | busy | unreachable  before anything moved (a pre-move refusal)
        held                          both deployed and the health URL answers
        switched_back                 something failed; both services are back
                                      on the pairs they ran before
        superseded                    someone else replaced a digest during its
                                      watch: nothing more is deployed
        switch_back_failed            something failed and the way back did not
                                      complete, or nobody knows where a
                                      service is: a person is needed
    #>
    param(
        [Parameter(Mandatory = $true)][object]$Target,
        [Parameter(Mandatory = $true)][string]$Sha,
        [Parameter(Mandatory = $true)][string]$BackendDigest,
        [Parameter(Mandatory = $true)][string]$FrontendDigest,
        [Parameter(Mandatory = $true)][object]$WayBack,
        [scriptblock]$Smoke = $null,
        [scriptblock]$OnCall = $null
    )
    if (-not $Smoke) { $Smoke = { Test-StackDeploySmoke -Uri $Target.Healthz } }
    $steps = New-Object System.Collections.Generic.List[object]
    $tell = {
        param($Step)
        if (-not $OnCall) { return }
        $copy = @{}
        foreach ($k in $Step.Keys) { $copy[$k] = $Step[$k] }
        & $OnCall $copy | Out-Null
    }
    $call = {
        param([string]$Verb, [string]$Service, [string]$Hex, [string]$CallSha, [string]$PriorHex, [switch]$WaitBusy)
        $one = [ordered]@{ n = $steps.Count; sent_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); verb = $Verb; svc = $Service; digest = $Hex
            outcome = 'sent'; kind = $null; step = $null; id = $null; exit = $null; prior = $null }
        & $tell $one
        $r = $(if ($Verb -ceq 'check') { Invoke-StackDeploy -Target $Target -Verb $Verb -Service $Service -Digest $Hex -Sha $CallSha }
            else { Invoke-StackDeploySwap -Target $Target -Service $Service -Hex $Hex -Sha $CallSha -PriorHex $PriorHex -WaitBusy:$WaitBusy })
        $one.outcome = $r.Outcome; $one.kind = $r.Kind; $one.step = $r.Step; $one.id = $r.Id; $one.exit = $r.ExitCode
        if ($r.Result) { $one.prior = $r.Result.prior_digest }
        $steps.Add([pscustomobject]$one)
        & $tell $one
        Write-Host "  stack-deploy $Verb $Service`: $($r.Outcome)$(if ($r.Kind) { " ($($r.Kind))" })" -ForegroundColor DarkGray
        return $r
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
            $r = & $call 'deploy' $svc $p.PriorHex $p.PriorSha $p.Hex -WaitBusy
            if ($r.Outcome -notin @('ok', 'noop')) { $failed += "$svc back to $($p.PriorSha.Substring(0, 12)): $($r.Detail)" }
        }
        if ($failed.Count) { return ($failed -join '; ') }
        return $null
    }

    # 1. Every refusal check, both services, before anything moves.
    foreach ($svc in $want.Keys) {
        $r = & $call 'check' $svc $want[$svc].Hex $Sha
        if ($r.Outcome -notin @('ok', 'noop')) {
            $pre = $(if ($r.Outcome -in @('refused', 'busy')) { $r.Outcome } else { 'unreachable' })
            return (& $done $pre "$svc`:$(if ($r.Kind) { $r.Kind } else { $r.Outcome })" "check $svc`: $($r.Detail). Nothing was deployed.")
        }
        # The pair the switch-back would redeploy was read before this check.
        # The host's own answer says whether another deploy landed in between.
        if ("$($r.Result.prior_digest)" -cne $want[$svc].PriorHex) {
            return (& $done 'refused' "$svc`:way_back_moved" ("check $svc`: the host is pinned to $($r.Result.prior_digest), not $($want[$svc].PriorHex) " +
                    "as read a moment ago: another deploy landed. Nothing was deployed."))
        }
    }

    # 2. The backend.
    $svc = 'mykronos-backend'
    $r = & $call 'deploy' $svc $want[$svc].Hex $Sha $want[$svc].PriorHex
    $kind = "backend:$(if ($r.Kind) { $r.Kind } elseif ($r.Step) { $r.Step } else { $r.Outcome })"
    if ($r.Outcome -notin @('ok', 'noop')) {
        switch ($r.Outcome) {
            { $_ -in @('refused', 'busy') } { return (& $done $r.Outcome $kind "deploy $svc`: $($r.Detail). Nothing was deployed.") }
            'error' { return (& $done 'unreachable' $kind "deploy $svc`: $($r.Detail). Nothing was deployed.") }
            'rolled_back' { return (& $done 'switched_back' $kind "deploy $svc`: $($r.Detail); the tool put the previous backend back" $true) }
            'superseded' { return (& $done 'superseded' $kind "deploy $svc`: $($r.Detail); the frontend was not touched") }
            default { return (& $done 'switch_back_failed' "backend:$($r.Outcome)" "deploy $svc`: $($r.Detail)" $false) }
        }
    }
    $health = & $Smoke
    if (-not $health.Ok) {
        $why = & $back @('mykronos-backend')
        if ($why) { return (& $done 'switch_back_failed' 'smoke' "after the backend: $($health.Detail); the switch-back failed: $why" $false) }
        return (& $done 'switched_back' 'smoke' "after the backend: $($health.Detail); the backend is back on its previous pair" $true)
    }

    # 3. The frontend. Another call's lock is waited out here: the backend has
    #    moved, so giving up now would leave the two apart.
    $svc = 'mykronos-frontend'
    $r = & $call 'deploy' $svc $want[$svc].Hex $Sha $want[$svc].PriorHex -WaitBusy
    if ($r.Outcome -in @('ok', 'noop')) {
        $health = & $Smoke
        if ($health.Ok) { return (& $done 'held' $null "both services run $($Sha.Substring(0, 12)); $($health.Detail)") }
        $why = & $back @('mykronos-frontend', 'mykronos-backend')
        if ($why) { return (& $done 'switch_back_failed' 'smoke' "after the frontend: $($health.Detail); the switch-back failed: $why" $false) }
        return (& $done 'switched_back' 'smoke' "after the frontend: $($health.Detail); both services are back on their previous pairs" $true)
    }
    $kind = "frontend:$(if ($r.Kind) { $r.Kind } elseif ($r.Step) { $r.Step } else { $r.Outcome })"
    if ($r.Outcome -eq 'superseded') {
        return (& $done 'superseded' $kind "deploy $svc`: $($r.Detail); the backend stays on $($Sha.Substring(0, 12)) until a person knows who did it")
    }
    if ($r.Outcome -eq 'unknown') {
        # The new frontend may be what runs. Putting the backend back would be
        # a guess, and the two would be apart if it is wrong.
        return (& $done 'switch_back_failed' 'frontend:unknown' ("deploy $svc`: $($r.Detail); the backend stays on $($Sha.Substring(0, 12)): " +
                'nothing says which frontend it would have to match') $false)
    }
    # The frontend did not deploy. Refused, busy, stopped before the tool or
    # rolled back, it is on its previous pair; a failed rollback is nowhere good.
    $why = & $back @('mykronos-backend')
    $frontendBack = ($r.Outcome -ne 'rollback_failed')
    if ($why -or -not $frontendBack) {
        $parts = @("deploy mykronos-frontend: $($r.Detail)")
        if (-not $frontendBack) { $parts += "the tool could not put the previous frontend back" }
        if ($why) { $parts += "the backend switch-back failed: $why" } else { $parts += 'the backend is back on its previous pair' }
        return (& $done 'switch_back_failed' $kind ($parts -join '; ') $false)
    }
    return (& $done 'switched_back' $kind "deploy mykronos-frontend: $($r.Detail); the backend is back on its previous pair" $true)
}
