<#
.SYNOPSIS
    The decision and the collectors behind MyKronos's scheduled deploy
    (TheHub #61610). Dot-sourced by Watch-AutoDeploy.ps1 and by the Pester
    tests in tests/.

.DESCRIPTION
    Two halves, kept apart on purpose:

    Get-AutoDeployDecision is PURE. It takes plain values (two shas, two
    booleans, two numbers, a clock, a list) and returns Deploy or Skip with
    every reason. It reads nothing and writes nothing, so every rule is
    tested without Docker, Concourse or a network (tests/AutoDeploy.Tests.ps1).

    The Get-* collectors below it are the only code that touches the host.
    Each returns a value or $null; $null means "could not ask", and the
    decision treats "could not ask" as a skip with its own reason, never as
    a pass. An unread host is not a quiet one.

    The rules, in the order the headline is chosen (every failing rule is
    reported, the first one is the headline):

      no_promoted_build     Concourse has no succeeded `promote` build to read
      main_unread           the main head could not be read
      main_ahead_of_promote main has a newer commit than the last promote:
                            wait for that commit's promote, do not ship the
                            older one over it
      split_release         [TheHub #63477] the stack host's two services run
                            different commits: no deploy starts over that.
                            There the next two are about both services: either
                            one's sha unread, or both on the promoted sha
      running_unread        the running image's sha could not be read, so
                            there would be nothing to roll back to
      already_running       production already runs the promoted sha
      ratchet_timed_out     the deploy ratchet (D-183) was asked about the
                            promoted sha over the running one and gave no
                            verdict in time: the server stopped the
                            evaluation, or the watcher's own wait ran out
      ratchet_in_progress   an earlier evaluation is still running on the
                            server, so this tick's question started none
      ratchet_unread        the ratchet could not be asked (no token, no
                            connection, an HTTP error); the detail says which
      ratchet_not_asked     there was no promoted sha to ask about; never
                            the headline (no_promoted_build is)
                            All four fail closed: a skip and never a pass
      ratchet_refused       the ratchet refused it (score raised, an
                            introduced critical or high, a latched No-Go,
                            no decision yet); deploy.ps1 would refuse too
      verdict_pending       the verdict promote stored for the sha is still
                            being computed (a promote, oracle-gate or
                            publish build for it is running); deploy.ps1
                            -Fast would refuse it (digest_unverified), so wait
      verdict_unjudged      the stored verdict is not clean (missing,
                            not-promoted, not-judged, inconsistent, stale,
                            not-built-by-ci); -Fast would refuse it
      verdict_unread        the stored verdict could not be read: fail
                            closed, a skip and never a pass
      no_way_back           the running containers' image ids could not be
                            read, so -Fast could not switch back and would
                            refuse it (no_way_back)
      rollback_unavailable  the images of the sha production runs now are
                            not on this host and in the registry, so a
                            failed deploy would have no way back
      already_attempted     this sha was attempted before: one attempt per
                            sha. Only a run that moved the stack (or died
                            after it started) counts; a deploy.ps1 that
                            refused before changing anything (result
                            `not_attempted`, see below) does not
      lock_held             a MyKronos deploy holds the lock
      thehub_deploy_running TheHub's deploy holds its lock (one deploy on the
                            host at a time; they share the memory)
      vault_unread          Vault's seal state could not be read
      vault_sealed          Vault is sealed: a deploy would start half-blind,
                            so it is a skip, not a half deploy
      vm_memory_unread      the Docker VM's MemAvailable could not be read
      vm_memory_low         below the VM floor (4096 MB)
      windows_memory_unread
      windows_memory_low    below the Windows floor (1536 MB)
      quiet_hours           22:00-07:00 America/Phoenix (UTC-7 all year)
      remote_needs_fast     [TheHub #63477] the deploy target is the stack
                            host (MykronosDeployTarget = stack-deploy) and
                            the watcher runs -NoFast: deploy.ps1 deploys
                            there with -Fast only

    Four more are the watcher's own, written before the rules are asked and
    counted for the stuck alert like them: attempts_unread, registry_setting,
    target_invalid (the deploy target cannot be read) and caller_file (the
    stack-deploy target's own file is missing or holds what it may not).

    THE STACK HOST (TheHub #63477). With -RemoteTarget the running sha, the
    way back and the rollback supply come from the host's deploy tool
    (`status`, StackDeployClient.ps1), and the two rules about THIS host's
    Docker (Vault's seal, the Docker VM's memory) do not apply: nothing runs
    here. Nor does the -Restore rollback: deploy.ps1 switches the stack host
    back itself, and what it cannot put back needs a person (the incident).
    No collector asks this host's Docker, Vault or backend/.env there; the
    ratchet is asked with the caller's own viewer token, and an allow that
    raises the score reads as ratchet_refused (rise_unrecorded).

    TWO COMMITS (split_release). A release there is two calls, the backend's
    deploy and then the frontend's, so a run that ends or is cut off between
    them leaves the backend on the new commit and the frontend on the old
    one, both healthy. "Runs" is therefore both commits everywhere on that
    target: in the decision (-FrontendSha), in Test-StackOn and in
    Get-AutoDeployOutcome (-Split). A split is never a success, never
    already_running, and has an incident that names both commits, from the
    run that left it or from the first later tick that sees it. NO TICK
    DEPLOYS OVER ONE, not the same commit again and not a newer one, because:
      - the ratchet compares the new commit with THE running one, and there
        are two;
      - the way back would be the split itself, so a deploy that failed
        would put it back and say switched_back;
      - whatever left it (a failed switch-back, a person at the host's
        console) may still be why the next one fails, and a retry every ten
        minutes is what the one attempt per sha is there to stop.
    A person ends it at the host: the service that is behind is deployed at
    the commit the other one runs, and at ITS OWN digest for that commit.
    Each service has its own image, so the tool refuses the other service's
    digest (not_in_registry); one that is off its pin it refuses whatever the
    digest (drift). Where that digest is to be read: docs/OPERATOR-TASKS.md
    and the incident. The next tick then goes on by itself.

    PRE-MOVE REFUSAL VS ATTEMPT (TheHub #61644). deploy.ps1 has two kinds
    of failure and the one-attempt-per-sha memo must not confuse them:

      a PRE-MOVE REFUSAL  deploy.ps1 stopped before it pulled or changed
                          anything: the risk gate refused the sha or never
                          scored it, the deploy lock was held, a pull failed
                          (both images are pulled before either is tagged),
                          an override could not be recorded, backend/.env is
                          missing, the stack host refused it. It prints ONE machine-readable line,
                            DEPLOY-PRE-MOVE-REFUSAL kind=<kind>
                          and then throws as it always has (exit 1; 75 for
                          the lock, the code TheHub's deploy.sh uses).
                          Get-PreMoveRefusal reads it. The
                          memo records `attempted: false, reason: <kind>`
                          and the sha is retried on a later tick once the
                          blocker clears (capped: retry_cap).
      an ATTEMPT          anything else: deploy.ps1 got past those checks,
                          so images were pulled and compose was brought up.
                          A failure after that (unhealthy, a mismatch, a
                          rollback) spends the sha's one attempt, even when
                          the old stack happens to still be healthy.

    The line and a failing exit are both required: a run that printed the
    line and exited 0 (or is still running, 124) is not a refusal, and a
    failure with no line is an attempt. The watcher's own pre-checks (lock,
    Vault, both memory floors) skip with a reason before deploy.ps1 is ever
    called, so the refusals above are the ones only deploy.ps1 can see.

    The forward deploy is always passed the decision's FULL 40-character
    lowercase sha (Get-DeployScriptArgumentList -RequireFullSha): a short
    tag can name two commits, and TheHub's deploy script refuses one.

    -FAST'S OWN QUESTIONS COME FIRST (TheHub #62774). The forward deploy
    takes deploy.ps1 -Fast, which refuses before anything moves when the
    verdict promote stored for the sha is not clean (digest_unverified) or
    when it cannot read the running image ids it keeps as its way back
    (no_way_back). Left to deploy.ps1, each of those was a Deploy line,
    a lock, an incident and a spent retry for a sha that could not ship.
    The decision now asks both first, answered by deploy.ps1's own readers
    (Get-DeployVerdict in DeployVerdict.ps1, Get-SwitchBackImage in
    DeployWatch.ps1), so Deploy means -Fast will not refuse it for either.
    Asked only when the forward deploy takes -Fast and only about a sha that
    would replace what runs. An unread answer is a skip (verdict_unread,
    no_way_back), never a pass: deploy.ps1 -Fast refuses on the same
    unread answer, so deferring to it would change nothing but the noise.

    ASCII only.
#>

# The contract with deploy.ps1 for a refusal before anything moved (61644).
$script:PreMoveRefusalMarker = 'DEPLOY-PRE-MOVE-REFUSAL'
$script:DeployLockExitCode = 75

# [TheHub #63474] The registry is the operator's one setting
# (Get-RegistryEndpoint), the one deploy.ps1 reads.
. (Join-Path $PSScriptRoot '..\OperatorEndpoint.ps1')

# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

function Test-ShaMatch {
    # Two shas name the same commit when both are hex and one is a prefix of
    # the other, at 7 characters or more. The running image may carry a full
    # sha while a log line carries 12, and either way round is the same
    # commit.
    param([string]$A, [string]$B)
    if (-not $A -or -not $B) { return $false }
    $a = $A.Trim().ToLowerInvariant()
    $b = $B.Trim().ToLowerInvariant()
    if ($a -notmatch '^[0-9a-f]{7,40}$' -or $b -notmatch '^[0-9a-f]{7,40}$') { return $false }
    return ($a.StartsWith($b) -or $b.StartsWith($a))
}

function Get-StackSplit {
    # PURE. [TheHub #63477] "backend <sha>, frontend <sha>" when the stack
    # host's two services run different commits, else $null. A commit that
    # was not read is not a split: it is running_unread, or not healthy.
    param([AllowNull()][AllowEmptyString()][string]$Backend, [AllowNull()][AllowEmptyString()][string]$Frontend)
    if (-not $Backend -or -not $Frontend -or (Test-ShaMatch $Backend $Frontend)) { return $null }
    return "backend $Backend, frontend $Frontend"
}

function Test-QuietHour {
    # True when the clock, moved to the operator's zone, is inside
    # [StartHour, EndHour). A window that wraps midnight (22 -> 7) is the
    # normal case. Arizona keeps UTC-7 all year, so a fixed offset is exact.
    param(
        [Parameter(Mandatory = $true)][DateTime]$NowUtc,
        [int]$StartHour = 22,
        [int]$EndHour = 7,
        [int]$UtcOffsetHours = -7
    )
    if ($StartHour -eq $EndHour) { return $false }
    $hour = $NowUtc.AddHours($UtcOffsetHours).Hour
    if ($StartHour -lt $EndHour) { return ($hour -ge $StartHour -and $hour -lt $EndHour) }
    return ($hour -ge $StartHour -or $hour -lt $EndHour)
}

function Test-AutoDeployAttempted {
    # PURE. True when the memo holds an entry for Sha that counts as the one
    # attempt: anything but 'not_attempted' or `attempted: false`. A bare
    # string is a sha that counts.
    param([AllowNull()][object[]]$Attempts, [string]$Sha)
    foreach ($a in @($Attempts)) {
        if ($null -eq $a) { continue }
        if ($a -is [string]) { $aSha = $a; $aResult = 'started' }
        else { $aSha = [string]$a.sha; $aResult = [string]$a.result }
        if ($aResult -eq 'not_attempted') { continue }
        if ($a -isnot [string] -and $a.PSObject.Properties['attempted'] -and $a.attempted -eq $false) { continue }
        if (Test-ShaMatch $Sha $aSha) { return $true }
    }
    return $false
}

function ConvertTo-UtcTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [DateTime]) { return $Value.ToUniversalTime() }
    return [DateTime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)
}

function Get-AutoDeployRetryCap {
    <#
        PURE. A not_attempted run spends nothing, so without a cap a head
        the gate keeps refusing (or never scores) is retried every tick, and
        an unjudged one holds the lock ~45 of every ~55 minutes. The memo
        entry for a sha carries not_attempted_count and the first and last
        times; Capped is true when Cap or more fell inside the window that
        started at the first. A new sha has its own entry, so it starts at 0.
        Returns $null when the memo has no not_attempted entry for Sha.
    #>
    param(
        [AllowNull()][object[]]$Attempts,
        [string]$Sha,
        [Parameter(Mandatory = $true)][DateTime]$NowUtc,
        [int]$Cap = 3,
        [int]$WindowHours = 24
    )
    foreach ($a in @($Attempts)) {
        if ($null -eq $a -or $a -is [string]) { continue }
        if (-not (Test-ShaMatch $Sha ([string]$a.sha))) { continue }
        if ([string]$a.result -ne 'not_attempted') { continue }
        $count = 0
        if ($null -ne $a.not_attempted_count) { $count = [int]$a.not_attempted_count }
        $first = ConvertTo-UtcTime $a.not_attempted_first
        if (-not $first) { $first = ConvertTo-UtcTime $a.at }
        if (-not $first) { $first = $NowUtc }
        $until = $first.AddHours($WindowHours)
        $capped = ($count -ge $Cap -and $NowUtc -lt $until)
        return [pscustomobject]@{
            Capped = $capped; Count = $count
            First = $first.ToString('yyyy-MM-ddTHH:mm:ssZ'); Until = $until.ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
    }
    return $null
}

function Get-NotAttemptedTally {
    <#
        PURE. The not_attempted counters for Sha after one more such run at
        NowUtc, from the sha's previous memo entry (or $null). A run whose
        window (WindowHours from the first) has passed starts a new window
        at 1.
    #>
    param(
        [AllowNull()][object]$Previous,
        [Parameter(Mandatory = $true)][DateTime]$NowUtc,
        [int]$WindowHours = 24
    )
    $count = 0
    $first = $null
    if ($Previous -and $null -ne $Previous.not_attempted_count) {
        $count = [int]$Previous.not_attempted_count
        $first = ConvertTo-UtcTime $Previous.not_attempted_first
    }
    if (-not $first -or $NowUtc -ge $first.AddHours($WindowHours)) {
        $count = 0
        $first = $NowUtc
    }
    $stamp = $NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    return [ordered]@{
        not_attempted_count = $count + 1
        not_attempted_first = $first.ToString('yyyy-MM-ddTHH:mm:ssZ')
        not_attempted_last  = $stamp
    }
}

function Get-HubAuthHeader {
    <#
        TheHub #62803. Which header Watch-AutoDeploy sends the Hub, and from
        which file. Reads the files; never prints, logs or returns a path's
        content anywhere but the returned Value, which goes only into a
        request header.

        - CredentialFile present: its content must be a scoped Hub
          credential (hsc_...), sent as X-Hub-Credential. Anything else is
          refused, so a gate-token copy dropped into that file is never sent.
          The legacy file is not read at all.
        - CredentialFile absent, LegacyTokenFile present: X-Hub-Token, with
          Warning set. This is the rollback path (the operator restores the
          kept copy and deletes the credential file) and the window before
          the credential is minted; once the operator's script has deleted
          the copy, it is never taken.
        - Neither: throws, and the caller says the Hub was not told.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$CredentialFile,
        [string]$LegacyTokenFile = ''
    )
    if (Test-Path -LiteralPath $CredentialFile) {
        $value = ([IO.File]::ReadAllText($CredentialFile)).Trim()
        if (-not $value.StartsWith('hsc_')) {
            throw "the Hub credential file $CredentialFile does not hold a scoped credential (hsc_); refusing to send it"
        }
        return @{ Name = 'X-Hub-Credential'; Value = $value; Source = $CredentialFile; Warning = $null }
    }
    if ($LegacyTokenFile -and (Test-Path -LiteralPath $LegacyTokenFile)) {
        $value = ([IO.File]::ReadAllText($LegacyTokenFile)).Trim()
        if (-not $value) { throw "empty Hub token file $LegacyTokenFile" }
        return @{ Name = 'X-Hub-Token'; Value = $value; Source = $LegacyTokenFile
            Warning = "no scoped Hub credential at $CredentialFile; using the older token file (TheHub #62803: the operator mints the credential)" }
    }
    throw "no Hub credential at $CredentialFile"
}

function Get-DeployScriptArgumentList {
    <#
        PURE. The child pwsh's arguments for deploy.ps1. -RequireFullSha (the
        forward deploy) refuses anything but the full 40-character lowercase
        sha the decision chose: a 12-character tag was refused by a deploy
        script on 2026-11-13, and a prefix can name two commits. A rollback
        passes the tag the running images carry, which a hand deploy may
        have made shorter, so it needs only 7 to 40 hex. -Restore (the
        rollback) adds deploy.ps1's -Restore: it ships the sha the failed
        deploy replaced without asking the ratchet, which may be down with
        the backend that failed (D-183, operator decision 2026-11-15).

        -Fast (TheHub #62424, the forward deploy only) adds deploy.ps1's
        -Fast: it deploys the digests promote's stored verdict names, with
        no wait for the gate, and watches 15 minutes with a switch-back. It
        needs the full sha the verdict names and never rides on a -Restore.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [AllowEmptyString()][string]$Tag,
        [Parameter(Mandatory = $true)][string]$Registry,
        [string[]]$Extra = @(),
        [switch]$RequireFullSha,
        [switch]$Restore,
        [switch]$Fast
    )
    if ($Fast -and $Restore) {
        throw "deploy.ps1 -Fast does not combine with -Restore: the way back never waits on a verdict"
    }
    if (($RequireFullSha -or $Fast) -and $Tag -cnotmatch '^[0-9a-f]{40}$') {
        throw "deploy.ps1 needs the full 40-character lowercase commit sha, got '$Tag'"
    }
    if ($Tag -cnotmatch '^[0-9a-f]{7,40}$') { throw "not a commit sha: '$Tag'" }
    $restoreArg = @()
    if ($Restore) { $restoreArg = @('-Restore') }
    if ($Fast) { $restoreArg = @('-Fast') }
    return @('-NoProfile', '-NonInteractive', '-File', ('"{0}"' -f $ScriptPath),
        '-Tag', $Tag, '-Registry', $Registry) + $restoreArg + @($Extra)
}

function Get-PreMoveRefusal {
    <#
        PURE. The kind of a deploy.ps1 refusal that came before anything
        moved, or $null when the run got past those checks (an attempt).
        Needs BOTH a failing exit (not 0, not 124 = still running) and the
        line `DEPLOY-PRE-MOVE-REFUSAL kind=<kind>` in its output. 75 is
        deploy.ps1's documented "another deploy holds the lock, nothing
        pulled", so it is lock_held even without the line.
    #>
    param([int]$Code, [AllowNull()][AllowEmptyCollection()][string[]]$Lines = @())
    if ($Code -eq 0 -or $Code -eq 124) { return $null }
    $kind = $null
    $pattern = '^\s*' + [regex]::Escape($script:PreMoveRefusalMarker) + '\s+kind=([a-z_]+)\b'
    foreach ($line in @($Lines)) {
        if ($line -and $line -match $pattern) { $kind = $Matches[1] }
    }
    if ($kind) { return $kind }
    if ($Code -eq $script:DeployLockExitCode) { return 'lock_held' }
    return $null
}

function Get-DeployResultLine {
    <#
        PURE. [TheHub #63054, N5] What deploy.ps1 -Fast said about how it
        ended: the JSON of its last `DEPLOY-RESULT {json}` line (outcome,
        tag, kind, running_sha, frontend_sha, switch_back_ok), or $null when
        there is no such line or it does not parse. The outcomes: refused,
        staged, held, switched_back, switch_back_failed, superseded, error.
    #>
    param([AllowNull()][AllowEmptyCollection()][string[]]$Lines = @())
    $found = $null
    foreach ($line in @($Lines)) {
        if ($line -and $line -match '^DEPLOY-RESULT (\{.*\})\s*$') { $found = $Matches[1] }
    }
    if (-not $found) { return $null }
    try { $result = $found | ConvertFrom-Json } catch { return $null }
    if (-not $result -or -not $result.outcome) { return $null }
    return $result
}

function Get-AutoDeployOutcome {
    <#
        PURE. What a finished deploy.ps1 run amounts to, from what the
        watcher saw afterwards:
          Code              deploy.ps1's exit code (124 = still running)
          PreMoveRefusal    Get-PreMoveRefusal's kind, or $null: deploy.ps1
                            refused before anything moved
          HealthyOnNew      both containers healthy and the backend on H
                            (on the stack host: both services on H)
          HealthyOnPrevious both healthy and the backend still on the sha
                            that ran before (there: both services)
          Split             [TheHub #63477] Get-StackSplit's text when the
                            stack host's two services run different commits
                            afterwards, or $null. Then nothing else counts:
                            the release is not whole, whatever deploy.ps1
                            said it did and however healthy both are
          PreviousKnown     a rollback target was recorded
          Simulate          -SimulateFailedHealth: treat the new stack as
                            failed whatever it reports
          DeployResult      Get-DeployResultLine's answer, or $null. Read
                            FIRST (TheHub #63054): what deploy.ps1 says it
                            did outranks how the stack looks afterwards. A
                            failed switch-back can leave the new sha healthy,
                            which health alone read as success_with_warning.
                            Health decides only without the line, and for
                            `error` (a throw outside the swap: nothing says
                            what it left).
        Returns Result, Counted (does this spend the sha's one attempt),
        Rollback (should the watcher roll back), Reason (the refusal kind,
        split_release, or $null for any other attempt) and Why.
    #>
    param(
        [int]$Code,
        [AllowNull()][AllowEmptyString()][string]$PreMoveRefusal = $null,
        [AllowNull()][object]$DeployResult = $null,
        [bool]$HealthyOnNew,
        [bool]$HealthyOnPrevious,
        [bool]$PreviousKnown,
        [bool]$Simulate = $false,
        # [TheHub #63477] The deploy went to the stack host: there is no
        # -Restore there, so Rollback is never asked for; a person is.
        [bool]$RemoteTarget = $false,
        [AllowNull()][AllowEmptyString()][string]$Split = $null
    )
    function Format-Outcome([string]$Result, [bool]$Counted, [bool]$Rollback, [string]$Why, [string]$Reason = $null) {
        if ($RemoteTarget -and $Rollback) {
            $Rollback = $false
            $Why = "$Why. The stack-deploy target has no -Restore here: deploy.ps1 already tried the way back, so a person is needed (the incident)"
        }
        return [pscustomobject]@{ Result = $Result; Counted = $Counted; Rollback = $Rollback; Why = $Why
            Reason = $(if ($Reason) { $Reason } else { $null }) }
    }
    if ($Code -eq 124) {
        return (Format-Outcome 'timeout' $true $false 'deploy.ps1 still running; left running, lock held')
    }
    if ($PreMoveRefusal) {
        # deploy.ps1 said, with its exit code and its marker line, that it
        # stopped before it pulled or changed anything. Nothing moved, so
        # the sha's one attempt is not spent and there is nothing to roll
        # back, whatever state the stack was already in.
        return (Format-Outcome 'not_attempted' $false $false (
                "deploy.ps1 refused before anything moved ($PreMoveRefusal, exit $Code); production is unchanged") $PreMoveRefusal)
    }
    $said = $(if ($DeployResult) { "$($DeployResult.outcome)" } else { '' })
    if ($Split) {
        return (Format-Outcome 'failed' $true $false ("the stack host's two services run different commits: $Split " +
                "(deploy.ps1 exited $Code$(if ($said) { ", saying $said" } else { ' with no result line' })). A person is needed") 'split_release')
    }
    $on = $(if ($DeployResult -and $DeployResult.running_sha) { " (production runs $($DeployResult.running_sha))" } else { '' })
    $told = switch ($said) {
        'held' {
            if ($Simulate) { break }
            if ($Code -eq 0) { @('success', $false, 'deploy.ps1 said held: the watch held on the new sha') }
            else { @('success_with_warning', $false, "deploy.ps1 said held, then exited $Code") }
        }
        'switched_back' {
            @('failed', $false, "deploy.ps1 said switched_back ($($DeployResult.kind)): it put the previous images back itself$on, so nothing is rolled back")
        }
        'switch_back_failed' {
            if ($PreviousKnown) { @('failed', $true, "deploy.ps1 said switch_back_failed ($($DeployResult.kind))${on}: -Restore restores or resumes the previous sha") }
            else { @('failed', $false, "deploy.ps1 said switch_back_failed ($($DeployResult.kind))$on and no previous sha was recorded; rollback impossible") }
        }
        'superseded' {
            @('failed', $false, "deploy.ps1 said superseded: another deploy replaced the sha during its watch$on; nothing is rolled back")
        }
    }
    if ($told) { return (Format-Outcome -Result $told[0] -Counted $true -Rollback $told[1] -Why $told[2]) }
    if ($HealthyOnNew -and -not $Simulate) {
        if ($Code -eq 0) { return (Format-Outcome 'success' $true $false 'healthy on the new sha') }
        # The deploy's intent was met; something after it (the briefing,
        # the recorder) exited non-zero. Rolling back a healthy, correct
        # stack would be the worse outcome.
        return (Format-Outcome 'success_with_warning' $true $false "deploy.ps1 exited $Code but both containers are healthy on the new sha")
    }
    if ($HealthyOnPrevious -and -not $Simulate) {
        # No refusal marker: deploy.ps1 got past its pre-move checks, pulled
        # and ran compose, and still the old stack is what answers (compose
        # up failed before recreating, say). That IS the attempt; it is not
        # retried. There is nothing to roll back to that is not running.
        return (Format-Outcome 'failed' $true $false "deploy.ps1 exited $Code after its pre-move checks; production is still healthy on the previous sha, so nothing is rolled back")
    }
    if (-not $PreviousKnown) {
        return (Format-Outcome 'failed' $true $false 'no previous sha was recorded; rollback impossible')
    }
    return (Format-Outcome 'failed' $true $true 'the stack changed and is not healthy on the new sha')
}

function Step-AutoDeployStreak {
    <#
        PURE. Counts consecutive ticks whose headline is the same blocking
        reason, so a watcher that is stuck (a lock left by a killed run, a
        sealed Vault, an unreadable Docker) says so once instead of skipping
        silently forever. Waiting states are not blocking: ready, quiet
        hours, already running, already attempted, waiting for promote,
        waiting for the stored verdict (verdict_pending). Nor is a deploy
        gate that gives no verdict: Step-GateHealth reports that, on a clock
        a changing headline does not reset.
        Returns the new streak (Reason, Count, Alerted) and Alert: $true on
        exactly the tick the count reaches Threshold, once per streak.
    #>
    param(
        [AllowNull()][object]$Previous,
        [AllowNull()][string]$Reason,
        [int]$Threshold = 6
    )
    $waiting = @('ready', 'quiet_hours', 'already_running', 'already_attempted', 'main_ahead_of_promote', 'verdict_pending',
        'ratchet_timed_out', 'ratchet_in_progress', 'ratchet_unread', 'ratchet_not_asked')
    if (-not $Reason -or $waiting -contains $Reason) {
        return [pscustomobject]@{ Reason = $Reason; Count = 0; Alerted = $false; Alert = $false }
    }
    $count = 1
    $alerted = $false
    if ($Previous -and ([string]$Previous.Reason) -eq $Reason) {
        $count = [int]$Previous.Count + 1
        $alerted = [bool]$Previous.Alerted
    }
    $alert = ($count -ge $Threshold -and -not $alerted)
    if ($alert) { $alerted = $true }
    return [pscustomobject]@{ Reason = $Reason; Count = $count; Alerted = $alerted; Alert = $alert }
}

function Get-RatchetOutcome {
    <#
        PURE. What asking the deploy gate came to, from Get-RatchetAnswer's
        return: 'answered' (a verdict, a refusal included), 'timed_out',
        'in_progress', 'unread' (asked or not, no verdict and no better
        name), or 'not_asked' (no promoted sha to ask about).
    #>
    param([AllowNull()][object]$Ratchet, [AllowNull()][AllowEmptyString()][string]$PromotedSha)
    if ($null -ne $Ratchet -and $Ratchet.PSObject.Properties.Name -contains 'allow') { return 'answered' }
    if ("$PromotedSha".Trim() -notmatch '^[0-9a-f]{40}$') { return 'not_asked' }
    if ($null -ne $Ratchet -and $Ratchet.Outcome -in @('timed_out', 'in_progress')) { return [string]$Ratchet.Outcome }
    return 'unread'
}

function Step-GateHealth {
    <#
        PURE. The clock on the deploy gate's silence (TheHub #63535). The
        streak above counts one HEADLINE, so a silent gate went unreported
        for hours under main_ahead_of_promote, and again while it alternated
        with verdict_unjudged. This counts the gate's own answers.

        Any verdict ends the silence. A tick with nothing to ask about
        changes nothing. Alert is $true once per silence: at least MinAsks
        questions in a row unanswered, the first AlertAfterMinutes ago or
        more (two failures either side of a night asleep are not an hour).
    #>
    param(
        [AllowNull()][object]$Previous,
        [Parameter(Mandatory = $true)][string]$Outcome,
        [Parameter(Mandatory = $true)][DateTime]$NowUtc,
        [int]$AlertAfterMinutes = 60,
        [int]$MinAsks = 3
    )
    $stamp = { param($At) if ($At) { $At.ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null } }
    $last = ConvertTo-UtcTime $Previous.LastAnswerAt
    $since = ConvertTo-UtcTime $Previous.UnansweredSince
    $asks = [int]$Previous.Asks
    $alerted = [bool]$Previous.Alerted
    $alert = $false
    if ($Outcome -eq 'answered') {
        $last = $NowUtc; $since = $null; $asks = 0; $alerted = $false
    } elseif ($Outcome -ne 'not_asked') {
        if (-not $since) { $since = $NowUtc }
        $asks++
        $alert = (-not $alerted -and $asks -ge $MinAsks -and ($NowUtc - $since).TotalMinutes -ge $AlertAfterMinutes)
        if ($alert) { $alerted = $true }
    }
    return [pscustomobject]@{ LastAnswerAt = (& $stamp $last); UnansweredSince = (& $stamp $since)
        Asks = $asks; Alerted = $alerted; Alert = $alert }
}

function Get-AutoDeployDecision {
    <#
        PURE. Returns:
          Action   'Deploy' or 'Skip'
          Reason   the headline code ('ready' on Deploy)
          Detail   one sentence for the headline
          Reasons  every failing rule, headline first: @{ Code; Detail }
          Checks   every rule that passed, by name
          Sha      the promoted sha (the one a deploy would ship)
          Mode     'DryRun' or 'Live'
          Execute  $true only for Deploy in Live mode: DryRun never runs
                   anything, whatever the decision
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string]$PromotedSha,
        [AllowNull()][AllowEmptyString()][string]$MainHead,
        [AllowNull()][AllowEmptyString()][string]$RunningSha,
        [bool]$LockHeld = $false,
        [bool]$OtherDeployRunning = $false,
        # $true sealed, $false unsealed, $null could not ask.
        [AllowNull()][object]$VaultSealed = $null,
        [AllowNull()][object]$VmFreeMB = $null,
        [AllowNull()][object]$WindowsFreeMB = $null,
        [Parameter(Mandatory = $true)][DateTime]$NowUtc,
        # The attempts memo: objects with .sha and .result, or bare shas.
        # An entry whose result is 'not_attempted' is ignored.
        [AllowNull()][object[]]$Attempts = @(),
        # $true when the running sha's images can be pulled back; $false or
        # $null (could not ask) is a skip: no deploy without a way back.
        [AllowNull()][object]$RollbackAvailable = $null,
        # The deploy ratchet's answer (D-183): an object with .allow and
        # .reasons, as GET /api/oracle/deploy-gate returns it; or what
        # Get-RatchetAnswer says when it gave no verdict (.Outcome, .Detail,
        # .Seconds), or $null. Only allow = true and verdict = 'allow' pass.
        [AllowNull()][object]$Ratchet = $null,
        # [TheHub #62774] $true when the forward deploy takes deploy.ps1
        # -Fast (the watcher passes -not $NoFast). Then the two answers
        # below are required, and an unread one is a skip.
        [bool]$Fast = $true,
        # Get-DeployVerdict's answer for the promoted sha (DeployVerdict.ps1):
        # .State clean | pending | unjudged | unasked, with .Kind and
        # .Detail; $null when it could not be asked. Only clean passes.
        [AllowNull()][object]$FastVerdict = $null,
        # The boolean $true when the running containers' image ids could be
        # read (Get-SwitchBackImage, DeployWatch.ps1): -Fast's way back.
        # Anything else is no_way_back.
        [AllowNull()][object]$WayBack = $null,
        # not_attempted runs of one sha allowed per window before retry_cap.
        [int]$RetryCap = 3,
        [int]$RetryWindowHours = 24,
        [ValidateSet('DryRun', 'Live')][string]$Mode = 'DryRun',
        [int]$VmFloorMB = 4096,
        [int]$WindowsFloorMB = 1536,
        [int]$QuietStartHour = 22,
        [int]$QuietEndHour = 7,
        [int]$UtcOffsetHours = -7,
        # [TheHub #63477] The deploy target is the stack host: this host's
        # Vault and Docker VM are not what a deploy there depends on.
        [bool]$RemoteTarget = $false,
        # The commit its frontend runs; $RunningSha is the backend's. There
        # "runs" is both, so an unread one is running_unread. Not used, and
        # not asked for, on the local target.
        [AllowNull()][AllowEmptyString()][string]$FrontendSha = $null
    )

    $reasons = New-Object System.Collections.Generic.List[object]
    $checks = New-Object System.Collections.Generic.List[string]
    function Add-Reason([string]$Code, [string]$Detail) {
        $reasons.Add([pscustomobject]@{ Code = $Code; Detail = $Detail })
    }
    function Get-Short([string]$Sha) {
        if (-not $Sha) { return '(none)' }
        if ($Sha.Length -gt 12) { return $Sha.Substring(0, 12) }
        return $Sha
    }

    $promoted = $(if ($PromotedSha) { $PromotedSha.Trim().ToLowerInvariant() } else { '' })
    $promotedOk = $promoted -match '^[0-9a-f]{40}$'

    # 1. What would ship, and is it the newest thing on main.
    if (-not $promotedOk) {
        Add-Reason 'no_promoted_build' 'no succeeded promote build with a full source sha was read from Concourse'
    } else {
        $checks.Add('promoted')
    }
    if (-not $MainHead -or $MainHead.Trim() -notmatch '^[0-9a-fA-F]{40}$') {
        Add-Reason 'main_unread' 'the head of main could not be read (git ls-remote origin main)'
    } elseif ($promotedOk -and -not (Test-ShaMatch $promoted $MainHead)) {
        Add-Reason 'main_ahead_of_promote' ("main is at $(Get-Short $MainHead) and the last promote is " +
            "$(Get-Short $promoted): wait for the newer commit's promote")
    } elseif ($promotedOk) {
        $checks.Add('promoted_is_main_head')
    }

    # 2. Is it already there, and was it tried.
    $split = $(if ($RemoteTarget) { Get-StackSplit -Backend $RunningSha -Frontend $FrontendSha } else { $null })
    if (-not $RunningSha) {
        Add-Reason 'running_unread' 'the running mykronos-backend reports no MYKRONOS_BUILD_SHA, so there is nothing to roll back to'
    } elseif ($RemoteTarget -and -not $FrontendSha) {
        Add-Reason 'running_unread' ("the stack host did not say which commit mykronos-frontend runs (the backend runs " +
            "$(Get-Short $RunningSha)), so what runs there is not known")
    } elseif ($split) {
        Add-Reason 'split_release' ("the stack host's two services run different commits: $split. A release stopped between them " +
            "or one was deployed alone; nothing deploys over it")
    } elseif ($promotedOk -and (Test-ShaMatch $promoted $RunningSha)) {
        Add-Reason 'already_running' "production already runs $(Get-Short $promoted)"
    } else {
        $checks.Add('production_behind')
        if ($RollbackAvailable -eq $true) {
            $checks.Add('rollback_available')
        } else {
            Add-Reason 'rollback_unavailable' ("the images of $(Get-Short $RunningSha), which production runs now, " +
                'could not be found on this host and in the registry: a failed deploy would have no way back')
        }
    }
    # 2b. Would the ratchet let it replace what runs (D-183). Fail closed: an
    #     unread ratchet is a skip of its own, never a pass.
    $asked = Get-RatchetOutcome -Ratchet $Ratchet -PromotedSha $promoted
    $cause = $(if ($Ratchet -and $Ratchet.Detail) { [string]$Ratchet.Detail } else { 'no answer' })
    if ($asked -eq 'not_asked') {
        Add-Reason 'ratchet_not_asked' 'the deploy gate was not asked: there is no promoted sha to ask about'
    } elseif ($asked -eq 'timed_out') {
        Add-Reason 'ratchet_timed_out' ("deploy gate timed out after $($Ratchet.Seconds) s, so nothing was judged " +
            "($cause); the gate fails closed")
    } elseif ($asked -eq 'in_progress') {
        Add-Reason 'ratchet_in_progress' ("the deploy gate's previous evaluation is still running on the server, so no new one " +
            "was started ($cause); the gate fails closed")
    } elseif ($asked -eq 'unread') {
        Add-Reason 'ratchet_unread' ('the deploy ratchet (GET /api/oracle/deploy-gate) could not be asked ' +
            "about the promoted sha over the running one ($cause); the gate fails closed")
    } elseif ($Ratchet.allow -is [bool] -and $Ratchet.allow -and $Ratchet.verdict -eq 'allow') {
        $checks.Add('ratchet_allows')
    } else {
        $said = @($Ratchet.reasons | ForEach-Object { "[$($_.code)] $($_.message)" }) -join ' '
        Add-Reason 'ratchet_refused' ("the deploy ratchet refused $(Get-Short $promoted) over " +
            "$(Get-Short $RunningSha): $said")
    }
    # One attempt per sha, read before 2c: an attempted sha is a wait
    # (already_attempted), so -Fast's questions about it are not asked.
    # Otherwise a verdict that goes stale after the attempt would head the
    # line with a refusal and count a false stuck streak.
    $tried = $false
    if ($promotedOk -and (Test-AutoDeployAttempted -Attempts $Attempts -Sha $promoted)) { $tried = $true }
    # 2c. Would deploy.ps1 -Fast refuse it before anything moves (TheHub
    #     #62774)? Only about a sha that would replace what runs and was not
    #     attempted, and only when the forward deploy takes -Fast. Fail
    #     closed, like the ratchet.
    $candidate = ($promotedOk -and $RunningSha -and -not (Test-ShaMatch $promoted $RunningSha))
    if ($Fast -and $candidate -and -not $tried) {
        $hasState = ($null -ne $FastVerdict -and $FastVerdict -isnot [string] -and
            $null -ne $FastVerdict.PSObject.Properties['State'])
        $state = $(if ($hasState) { [string]$FastVerdict.State } else { '' })
        $kind = $(if ($hasState -and $FastVerdict.Kind) { [string]$FastVerdict.Kind } else { 'unknown' })
        $read = $(if ($hasState -and $FastVerdict.Detail) { [string]$FastVerdict.Detail } else { 'no answer from the reader' })
        if ($state -eq 'clean') {
            $checks.Add('verdict_clean')
        } elseif ($state -eq 'pending') {
            Add-Reason 'verdict_pending' ("deploy.ps1 -Fast would refuse $(Get-Short $promoted) (digest_unverified): " +
                "its stored verdict is still being computed ($read); wait for that build")
        } elseif ($state -eq 'unjudged') {
            Add-Reason 'verdict_unjudged' ("deploy.ps1 -Fast would refuse $(Get-Short $promoted) (digest_unverified): " +
                "no clean stored verdict, $kind ($read)")
        } else {
            Add-Reason 'verdict_unread' ("the stored deploy verdict for $(Get-Short $promoted) could not be read " +
                "($read); deploy.ps1 -Fast refuses without one, so this is a skip, never a pass")
        }
        if ($WayBack -is [bool] -and $WayBack) {
            $checks.Add('way_back')
        } else {
            Add-Reason 'no_way_back' ("deploy.ps1 -Fast would refuse $(Get-Short $promoted) (no_way_back): the image ids " +
                "the running containers use could not be read, so a fast deploy could not switch back")
        }
    }
    if ($tried) {
        Add-Reason 'already_attempted' "$(Get-Short $promoted) was attempted before; one attempt per sha (remove it from attempts.json to retry)"
    } else {
        $checks.Add('not_attempted')
    }
    $cap = $null
    if ($promotedOk -and -not $tried) {
        $cap = Get-AutoDeployRetryCap -Attempts $Attempts -Sha $promoted -NowUtc $NowUtc `
            -Cap $RetryCap -WindowHours $RetryWindowHours
    }
    if ($cap -and $cap.Capped) {
        Add-Reason 'retry_cap' ("$(Get-Short $promoted) stopped before changing anything $($cap.Count) times since " +
            "$($cap.First) (a pre-move refusal: the gate refused or never answered, a pull failed, the lock was taken); " +
            "no more tries until $($cap.Until) or a new promoted head")
    } elseif ($cap) {
        $checks.Add('under_retry_cap')
    }

    # 3. Is the host free and fit.
    if ($LockHeld) { Add-Reason 'lock_held' 'another MyKronos deploy holds the deploy lock' } else { $checks.Add('lock_free') }
    if ($OtherDeployRunning) { Add-Reason 'thehub_deploy_running' 'TheHub deploy.sh holds its lock; one deploy on the host at a time' } else { $checks.Add('no_thehub_deploy') }

    if ($RemoteTarget) {
        # [TheHub #63477] Nothing runs on this host's Docker: its Vault and VM
        # are not asked. Only deploy.ps1 -Fast deploys to the stack host.
        $checks.Add('vault_not_here')
        $checks.Add('vm_memory_not_here')
        if (-not $Fast) {
            Add-Reason 'remote_needs_fast' ('MykronosDeployTarget is stack-deploy and only deploy.ps1 -Fast deploys there; ' +
                're-register the task without -NoFast')
        }
    } elseif ($null -eq $VaultSealed) {
        Add-Reason 'vault_unread' 'vault status could not be read from mykronos-vault'
    } elseif ([bool]$VaultSealed) {
        Add-Reason 'vault_sealed' 'Vault is sealed: run deploy/concourse/vault-unseal.ps1; a sealed Vault is a skip, not a half deploy'
    } else {
        $checks.Add('vault_unsealed')
    }

    if ($RemoteTarget) {
        # Counted above (vm_memory_not_here).
    } elseif ($null -eq $VmFreeMB) {
        Add-Reason 'vm_memory_unread' 'MemAvailable in the Docker VM could not be read'
    } elseif ([int]$VmFreeMB -lt $VmFloorMB) {
        Add-Reason 'vm_memory_low' "Docker VM has $([int]$VmFreeMB) MB available, below the $VmFloorMB MB floor"
    } else {
        $checks.Add('vm_memory')
    }
    if ($null -eq $WindowsFreeMB) {
        Add-Reason 'windows_memory_unread' 'free physical memory on Windows could not be read'
    } elseif ([int]$WindowsFreeMB -lt $WindowsFloorMB) {
        Add-Reason 'windows_memory_low' "Windows has $([int]$WindowsFreeMB) MB free, below the $WindowsFloorMB MB floor"
    } else {
        $checks.Add('windows_memory')
    }

    if (Test-QuietHour -NowUtc $NowUtc -StartHour $QuietStartHour -EndHour $QuietEndHour -UtcOffsetHours $UtcOffsetHours) {
        $local = $NowUtc.AddHours($UtcOffsetHours).ToString('HH:mm')
        Add-Reason 'quiet_hours' ("$local America/Phoenix (UTC$UtcOffsetHours); quiet " +
            ('{0:00}:00-{1:00}:00' -f $QuietStartHour, $QuietEndHour))
    } else {
        $checks.Add('outside_quiet_hours')
    }

    if ($reasons.Count -gt 0) {
        $head = $reasons[0]
        return [pscustomobject]@{
            Action  = 'Skip'
            Reason  = $head.Code
            Detail  = $head.Detail
            Reasons = $reasons.ToArray()
            Checks  = $checks.ToArray()
            Sha     = $(if ($promotedOk) { $promoted } else { $null })
            Mode    = $Mode
            Execute = $false
        }
    }
    $detail = "promote succeeded for main's head $(Get-Short $promoted), production runs $(Get-Short $RunningSha)"
    if ($Mode -eq 'DryRun') { $detail = "DRY RUN, nothing runs: would deploy. $detail" }
    return [pscustomobject]@{
        Action  = 'Deploy'
        Reason  = 'ready'
        Detail  = $detail
        Reasons = @()
        Checks  = $checks.ToArray()
        Sha     = $promoted
        Mode    = $Mode
        Execute = ($Mode -eq 'Live')
    }
}

# ---------------------------------------------------------------------------
# The attempt memo: one attempt per sha
# ---------------------------------------------------------------------------

function Read-AutoDeployAttemptList {
    # Every sha this watcher started, newest last. A missing file is "none";
    # an unreadable one is an exception, because silently forgetting every
    # attempt would let a failed sha be retried every ten minutes.
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $raw = Get-Content -LiteralPath $Path -Raw
    if (-not $raw -or -not $raw.Trim()) { return @() }
    $parsed = $raw | ConvertFrom-Json
    return @($parsed)
}

function Save-AutoDeployAttempt {
    # Replaces the entry for Sha (a 'started' becomes its result) and keeps
    # the newest 100.
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Sha,
        [Parameter(Mandatory = $true)][string]$Result,
        [hashtable]$Extra = @{}
    )
    $now = (Get-Date).ToUniversalTime()
    $all0 = @(Read-AutoDeployAttemptList -Path $Path)
    $prior = $all0 | Where-Object { $_.sha -eq $Sha } | Select-Object -Last 1
    $existing = @($all0 | Where-Object { $_.sha -ne $Sha })
    # `attempted` says in so many words whether this entry spends the sha's
    # one attempt (61644): false only for a refusal before anything moved,
    # whose kind is `reason`. 'started' is true: a watcher that dies
    # mid-deploy has spent it.
    $entry = [ordered]@{ sha = $Sha; result = $Result; attempted = ($Result -ne 'not_attempted')
        reason = $null; at = $now.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    foreach ($k in $Extra.Keys) { if ($k -ne 'release') { $entry[$k] = $Extra[$k] } }
    if ($Result -ne 'not_attempted') { $entry['attempted'] = $true }
    # [TheHub #63619] What each run of this sha sent to the stack host, for
    # Deploy-ByHand.ps1 -Action Back. Kept over a retry: the host keeps only
    # its newest call, and a refused check is one too.
    $releases = @(@($prior.releases) + @($Extra['release']) | Where-Object { $_ } | Select-Object -Last 20)
    if ($releases.Count) { $entry['releases'] = $releases }
    # The retry tally survives the 'started' that precedes every run, and
    # grows on each not_attempted (Get-AutoDeployRetryCap reads it).
    if ($Result -eq 'not_attempted') {
        $tally = Get-NotAttemptedTally -Previous $prior -NowUtc $now
        foreach ($k in $tally.Keys) { $entry[$k] = $tally[$k] }
    } elseif ($prior -and $null -ne $prior.not_attempted_count) {
        foreach ($k in @('not_attempted_count', 'not_attempted_first', 'not_attempted_last')) { $entry[$k] = $prior.$k }
    }
    $all = @($existing) + @([pscustomobject]$entry)
    if ($all.Count -gt 100) { $all = $all[($all.Count - 100)..($all.Count - 1)] }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # -InputObject, not the pipeline: a one-element array must stay an array.
    Set-Content -LiteralPath $Path -Encoding ascii -Value (ConvertTo-Json -InputObject @($all) -Depth 9)
}

function Write-AutoDeployJsonl {
    # One line per tick, decision or outcome. The durable record: the
    # console of a scheduled task is read by nobody.
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][hashtable]$Entry)
    # The keys a reader scans for first, then the rest in a stable order.
    $line = [ordered]@{ at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $lead = @('event', 'mode', 'action', 'reason', 'result', 'sha', 'detail')
    foreach ($k in $lead) { if ($Entry.ContainsKey($k)) { $line[$k] = $Entry[$k] } }
    foreach ($k in @($Entry.Keys | Sort-Object)) { if ($lead -notcontains $k) { $line[$k] = $Entry[$k] } }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Add-Content -LiteralPath $Path -Encoding ascii -Value ($line | ConvertTo-Json -Compress -Depth 6)
}

# ---------------------------------------------------------------------------
# Collectors: the only code here that touches the host. $null = could not ask.
# ---------------------------------------------------------------------------

function Get-PromotedSha {
    # The input commit of the newest SUCCEEDED build of mykronos/promote,
    # read anonymously (the job is public). promote passes only after
    # oracle-gate, so its sha has a risk decision by the time it is here.
    # Read through ConcourseRead.ps1's Read-ConcourseJson, which the caller
    # dot-sources (via DeployVerdict.ps1): the same address and CA as the
    # verdict, the operator's one Concourse setting (TheHub #63313), and no
    # address parameter of its own.
    param([string]$Pipeline = 'mykronos', [string]$Job = 'promote', [int]$TimeoutSec = 20)
    try {
        # Assigned first, then piped: a JSON array may come back as ONE
        # object, and @() around the call would wrap it again.
        $builds = Read-ConcourseJson -TimeoutSec $TimeoutSec `
            -Path "/api/v1/teams/main/pipelines/$Pipeline/jobs/$Job/builds?limit=25"
        $ok = $builds | Where-Object { $_.status -eq 'succeeded' } | Select-Object -First 1
        if (-not $ok) { return $null }
        $res = Read-ConcourseJson -TimeoutSec $TimeoutSec -Path "/api/v1/builds/$($ok.id)/resources"
        $src = @($res.inputs) | Where-Object { $_.name -eq 'source' } | Select-Object -First 1
        $sha = [string]$src.version.ref
        if ($sha -notmatch '^[0-9a-f]{40}$') { return $null }
        return [pscustomobject]@{ Sha = $sha; Build = [string]$ok.name; BuildId = $ok.id }
    } catch {
        return $null
    }
}

function Get-MainHead {
    # main as GitHub has it now, not as this checkout last fetched it. The
    # repository is public, so this needs no credential.
    param([string]$RepoRoot)
    try {
        $out = & git -C $RepoRoot ls-remote origin refs/heads/main 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        $first = (@($out) | Select-Object -First 1)
        if (-not $first) { return $null }
        $sha = ($first -split '\s+')[0]
        if ($sha -notmatch '^[0-9a-f]{40}$') { return $null }
        return $sha
    } catch {
        return $null
    }
}

function Get-RunningSha {
    # The same stamp deploy.ps1 confirms a deploy by: the image's own
    # MYKRONOS_BUILD_SHA. Only that one variable is matched; the rest of the
    # container's environment is never kept or printed.
    param([string]$Container = 'mykronos-backend')
    try {
        $lines = docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $Container 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        foreach ($line in $lines) {
            if ($line -match '^MYKRONOS_BUILD_SHA=([0-9a-f]{7,40})\s*$') { return $Matches[1] }
        }
    } catch {
        Write-Verbose 'docker inspect failed'
    }
    return $null
}

function Get-RatchetFailure {
    <#
        PURE. Why GET /api/oracle/deploy-gate gave no verdict, from the error
        Invoke-RestMethod raised after Seconds: Outcome ('timed_out',
        'in_progress' or 'unread'), Detail and Seconds. It has no `allow`, so
        nothing can read it as one. The exception's own text is not repeated:
        a header it rejects is quoted there, and the header is the token.
    #>
    param([Parameter(Mandatory = $true)][object]$ErrorRecord, [int]$Seconds)
    $outcome = 'unread'
    $e = $ErrorRecord.Exception
    $detail = $e.GetType().Name
    if ($e.HttpRequestError) { $detail = "$detail, $($e.HttpRequestError)" }
    $status = $null
    try { $status = [int]$e.Response.StatusCode } catch { $status = $null }
    if ($status) { $detail = "HTTP $status" }
    for ($inner = $e; $inner; $inner = $inner.InnerException) {
        if ($inner -is [TimeoutException] -or $inner -is [OperationCanceledException]) {
            $outcome = 'timed_out'; $detail = "the watcher stopped waiting"
        }
    }
    # The server's own word for it (a 503, TheHub #63535) outranks the rest.
    $said = $null
    try { $said = ("$($ErrorRecord.ErrorDetails.Message)" | ConvertFrom-Json).detail } catch { $said = $null }
    $known = @{ evaluation_timed_out = 'timed_out'; evaluation_in_progress = 'in_progress' }
    if ($said -and $said.code -is [string] -and $known.ContainsKey($said.code)) {
        $outcome = $known[$said.code]; $detail = [string]$said.message
    }
    return [pscustomobject]@{ Outcome = $outcome; Detail = $detail; Seconds = $Seconds }
}

function Get-RatchetAnswer {
    # GET /api/oracle/deploy-gate for the promoted sha over the running one
    # (D-183). A question that got no verdict returns Get-RatchetFailure's
    # object instead, and one that was never fit to send returns $null; the
    # server gives up first, so -TimeoutSec is for a server that cannot even
    # say so. The token is read from backend/.env by name and never printed.
    param(
        [string]$Sha,
        [string]$Deployed,
        [string]$EnvPath,
        [string]$Repo = 'ToddGBenson/mykronos',
        [string]$PlatformUrl = 'http://127.0.0.1:8100',
        [int]$TimeoutSec = 60
    )
    if (-not $Sha -or -not $EnvPath -or -not (Test-Path -LiteralPath $EnvPath)) { return $null }
    # Validated before they reach a URL: a sha is 7-40 lower-case hex, and
    # anything else is "could not ask", which the decision reads as a skip.
    # Escaped anyway, so a value that slipped past cannot add a parameter.
    if ($Sha -cnotmatch '^[0-9a-f]{7,40}$') { return $null }
    if ($Deployed -and $Deployed -cnotmatch '^[0-9a-f]{7,40}$') { return $null }
    $token = $null
    foreach ($name in @('MYKRONOS_ADMIN_TOKEN', 'MYKRONOS_VIEWER_TOKEN')) {
        $line = Select-String -LiteralPath $EnvPath -Pattern "^$name=" -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($line) { $token = $line.Line.Split('=', 2)[1].Trim(); break }
    }
    if (-not $token) {
        return [pscustomobject]@{ Outcome = 'unread'; Seconds = 0
            Detail = 'backend/.env has no MYKRONOS_ADMIN_TOKEN or MYKRONOS_VIEWER_TOKEN' }
    }
    $query = "repo=$([uri]::EscapeDataString($Repo))&commit=$([uri]::EscapeDataString($Sha))"
    if ($Deployed) { $query += "&deployed=$([uri]::EscapeDataString($Deployed))" }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        return Invoke-RestMethod -TimeoutSec $TimeoutSec -Headers @{ Authorization = "Bearer $token" } `
            -Uri "$PlatformUrl/api/oracle/deploy-gate?$query"
    } catch {
        return (Get-RatchetFailure -ErrorRecord $_ -Seconds ([int][Math]::Round($clock.Elapsed.TotalSeconds)))
    }
}

function Get-AutoDeployFastVerdict {
    <#
        deploy.ps1 -Fast's first question (TheHub #62774): the verdict
        promote stored for Sha, by deploy.ps1's own reader, Get-DeployVerdict
        (DeployVerdict.ps1, which the caller dot-sources). Read-only: it
        reads Concourse anonymously. Never throws: a reader that is missing,
        fails or answers without a State is `unasked`, which the decision
        reads as verdict_unread, a skip.
    #>
    param([string]$Sha)
    $answer = $null
    $why = 'the deploy-verdict reader gave no verdict'
    try {
        $answer = Get-DeployVerdict -Sha $Sha
    } catch {
        $answer = $null
        $why = "the deploy-verdict reader failed: $($_.Exception.Message)"
    }
    if ($null -ne $answer -and $answer -isnot [string] -and $null -ne $answer.PSObject.Properties['State']) { return $answer }
    return [pscustomobject]@{ State = 'unasked'; Kind = 'unreadable'; Detail = $why; Backend = $null; Frontend = $null; Build = $null }
}

function Get-AutoDeployWayBack {
    # deploy.ps1 -Fast's way back (TheHub #62774): $true when its own reader,
    # Get-SwitchBackImage (DeployWatch.ps1, dot-sourced by the caller), reads
    # the image ids both running containers use; $false otherwise, the case
    # in which -Fast refuses with no_way_back. Read-only; never throws.
    # [TheHub #63477] For the stack-deploy -Target, deploy.ps1's reader is
    # Get-StackDeployWayBack (StackDeployClient.ps1); the caller passes what
    # it read as -StackWayBack, so the host is asked once per tick.
    param([AllowNull()][object]$Target = $null, [AllowNull()][object]$StackWayBack = $null)
    if ($Target -and $Target.Remote) { return ($null -ne $StackWayBack) }
    try {
        return ($null -ne (Get-SwitchBackImage))
    } catch {
        return $false
    }
}

function Get-VaultSealed {
    # $true / $false, or $null when Vault did not answer. `vault status`
    # exits 2 when sealed and still prints the JSON, so the exit code is not
    # the answer; the field is.
    param([string]$Container = 'mykronos-vault')
    try {
        $out = docker exec -e VAULT_ADDR=http://127.0.0.1:8200 $Container vault status -format=json 2>$null
        if (-not $out) { return $null }
        $status = ($out -join "`n") | ConvertFrom-Json
        if ($null -eq $status.sealed) { return $null }
        return [bool]$status.sealed
    } catch {
        return $null
    }
}

function Get-VmFreeMB {
    # MemAvailable of the Docker VM. /proc/meminfo is not namespaced, so any
    # running container reads the VM's figure; no container is started to
    # measure it. The first container that answers wins.
    param([string[]]$Containers = @('mykronos-backend', 'mykronos-vault'))
    foreach ($c in $Containers) {
        try {
            $out = docker exec $c cat /proc/meminfo 2>$null
            if ($LASTEXITCODE -ne 0) { continue }
            foreach ($line in $out) {
                if ($line -match '^MemAvailable:\s+(\d+)\s+kB') { return [int]([int64]$Matches[1] / 1024) }
            }
        } catch {
            continue
        }
    }
    return $null
}

function Get-WindowsFreeMB {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        return [int]([int64]$os.FreePhysicalMemory / 1024)
    } catch {
        return $null
    }
}

function Get-RollbackImage {
    <#
        Can the sha production runs now be deployed again? deploy.ps1 pulls
        "$Registry/<image>:<tag>" for the backend and the frontend, so both
        must be in the registry; they are checked on this host too (docker
        image inspect). The tag may be the full sha or a prefix a hand
        deploy used, so the local tags are searched for either.
        Returns Available ($true, $false, $null = could not ask), Tag, Detail.
        [TheHub #63474] An empty -Registry is the operator's setting
        (Get-RegistryEndpoint), and the registry's API is asked over https
        unless it is this host. An unfit setting is "could not ask".
        [TheHub #63474, review N1] deploy.ps1 tags the sha it ran under the
        registry setting of THAT day ("<Registry>/<image>:<sha>"). After the
        setting moves (G9 runbook step 2) the sha production runs is tagged
        under today's default name only, until a deploy runs under the new
        one, so every tick was rollback_unavailable. When the setting is not
        the default, the default name is searched too, and an image found
        only there is asked of the setting's registry BY ITS DIGEST (the
        RepoDigests entry its pull recorded, what a -Restore pulls by), not by
        a tag the move's copy may not carry.
        [review N9] An image found under the setting's own name once it moved
        (a -Restore or a deploy since the move) is asked by its recorded
        digest too, and by tag only when it records none under that name.
        [review N10] A recorded digest that is not sha256:<64 lowercase hex>
        is no way back and is never put in a URL. With the setting at its
        default, every image is asked by tag, as before.
    #>
    param(
        [string]$Sha,
        [string]$Registry = '',
        [string[]]$Images = @('mykronos-backend', 'mykronos-frontend')
    )
    function Format-Answer($Available, [string]$Tag, [string]$Detail) {
        return [pscustomobject]@{ Available = $Available; Tag = $Tag; Detail = $Detail }
    }
    if (-not $Sha) { return (Format-Answer $null $null 'no running sha') }
    try {
        $endpoint = Get-RegistryEndpoint -Registry $Registry
    } catch {
        return (Format-Answer $null $null "the registry setting is unfit: $($_.Exception.Message)")
    }
    $Registry = $endpoint.Registry
    # http on this host only, localhost as 127.0.0.1 (::1 resets here); https elsewhere.
    $api = $endpoint.ApiBase
    $accept = 'application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, ' +
        'application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json'
    # The setting's own name first; today's default name too once it moved.
    $localNames = @($Registry)
    if ($Registry -ne $script:RegistryDefault) { $localNames += $script:RegistryDefault }
    $tag = $null
    foreach ($name in $Images) {
        $t = $null
        $localName = $null
        foreach ($candidate in $localNames) {
            try {
                $local = @(docker images --format '{{.Tag}}' "$candidate/$name" 2>$null)
                if ($LASTEXITCODE -ne 0) { return (Format-Answer $null $null 'docker images failed') }
            } catch {
                return (Format-Answer $null $null 'docker images failed')
            }
            if ($tag -and ($local -contains $tag)) {
                $t = $tag
            } else {
                $match = @($local | Where-Object { Test-ShaMatch $_ $Sha } | Sort-Object Length -Descending)
                if ($match.Count -gt 0) { $t = [string]$match[0] }
            }
            if ($t) { $localName = $candidate; break }
        }
        if (-not $t) {
            $searched = ($localNames | ForEach-Object { "$_/$name" }) -join ' or '
            return (Format-Answer $false $null "no local $searched tag for $Sha")
        }
        $ask = $t
        if ($localName -eq $Registry -and $Registry -eq $script:RegistryDefault) {
            # The setting is today's default: asked by tag, exactly as before.
            docker image inspect "$Registry/${name}:$t" 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) { return (Format-Answer $false $null "docker image inspect $Registry/${name}:$t failed") }
        } else {
            # The setting moved. [review N1] Tagged under today's name only:
            # the digest its pull recorded, or no way back. [review N9] Tagged
            # under the setting's own name (a -Restore or deploy since the
            # move): its recorded digest too, because the move's copy may
            # carry the digest and no <sha> tag; by tag only when the image
            # records no digest under that name. [review N10] A recorded
            # digest reaches the URL only as sha256:<64 lowercase hex>.
            $ref = "$localName/${name}:$t"
            $repoDigests = @(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' $ref 2>$null)
            if ($LASTEXITCODE -ne 0) { return (Format-Answer $false $null "docker image inspect $ref failed") }
            $prefix = "$localName/$name@"
            $recorded = @($repoDigests | ForEach-Object { "$_".Trim() } |
                    Where-Object { $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) } |
                    ForEach-Object { $_.Substring($prefix.Length) })
            if ($recorded.Count -gt 0) {
                if (-not ($recorded[0] -cmatch '^sha256:[0-9a-f]{64}\z')) {
                    return (Format-Answer $false $null "$ref records a digest that is not sha256:<64 hex>; not asked")
                }
                $ask = $recorded[0]
            } elseif ($localName -ne $Registry) {
                return (Format-Answer $false $null "$ref has no digest to ask $Registry for")
            }
        }
        try {
            Invoke-WebRequest -Method Head -Uri "$api/v2/$name/manifests/$ask" -Headers @{ Accept = $accept } `
                -TimeoutSec 15 -ErrorAction Stop | Out-Null
        } catch {
            $status = $null
            try { $status = [int]$_.Exception.Response.StatusCode } catch { $status = $null }
            $what = $(if ($ask -eq $t) { "${name}:$t" } else { "$name@$ask" })
            if ($status -eq 404) { return (Format-Answer $false $null "the registry has no $what (retention?)") }
            return (Format-Answer $null $null "the registry did not answer for $what")
        }
        if (-not $tag) { $tag = $t }
    }
    return (Format-Answer $true $tag "both images present as :$tag")
}

function Get-AutoDeployStackRollback {
    <#
        [TheHub #63477] The rollback supply on the stack host, in
        Get-RollbackImage's shape: Available when Get-StackDeployWayBack read
        the pair each service runs and is pinned to (the tool can deploy it
        again: it is in the host's registry, it runs now); $false on drift or
        an unread status; $null with no running sha. Tag is the running sha.
    #>
    param([AllowNull()][object]$StackWayBack, [AllowNull()][AllowEmptyString()][string]$Running)
    if (-not $Running) { return [pscustomobject]@{ Available = $null; Tag = $null; Detail = 'no running sha from the stack host' } }
    if ($null -eq $StackWayBack) {
        return [pscustomobject]@{ Available = $false; Tag = $null
            Detail = 'the stack host did not report each service on its pinned pair (drift, or status unread)' }
    }
    return [pscustomobject]@{ Available = $true; Tag = $Running
        Detail = "the stack host runs and pins backend $($StackWayBack.BackendSha.Substring(0, 12)), frontend $($StackWayBack.FrontendSha.Substring(0, 12))" }
}

function Get-StackState {
    # What the deploy is judged by afterwards on this host: both containers
    # healthy and the backend running the sha that was asked for. The stack
    # host's is Get-StackDeployStackState (StackDeployClient.ps1).
    param([string]$Backend = 'mykronos-backend', [string]$Frontend = 'mykronos-frontend')
    $b = (docker inspect -f '{{.State.Health.Status}}' $Backend 2>$null)
    $f = (docker inspect -f '{{.State.Health.Status}}' $Frontend 2>$null)
    return [pscustomobject]@{
        Backend  = $(if ($b) { [string]$b } else { 'missing' })
        Frontend = $(if ($f) { [string]$f } else { 'missing' })
        Sha      = (Get-RunningSha -Container $Backend)
    }
}

function Test-StackOn {
    # -RemoteTarget [TheHub #63477]: the frontend's commit is required too. A
    # state that does not carry one is then not on $Sha.
    param($State, [string]$Sha, [bool]$RemoteTarget = $false)
    return ($State.Backend -eq 'healthy' -and $State.Frontend -eq 'healthy' -and (Test-ShaMatch $State.Sha $Sha) -and
        (-not $RemoteTarget -or (Test-ShaMatch $State.FrontendSha $Sha)))
}
