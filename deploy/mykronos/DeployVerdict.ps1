<#
.SYNOPSIS
    The stored deploy verdict for a MyKronos commit (TheHub #62424, FD-4 of
    epic 61328). Dot-sourced by deploy.ps1 -Fast. Also the publish record
    (Get-PublishedDigest, TheHub #62970): the digests the publish jobs
    printed, which deploy.ps1 pulls when it does not deploy on the verdict.

.DESCRIPTION
    WHERE IT IS COMPUTED. Concourse pipeline mykronos. publish-backend and
    publish-frontend print, from their `kaniko` step, the one line
      pushed <registry>/mykronos-<image>:<sha> at sha256:<64 hex>
    with the digest kaniko wrote after the push. promote runs only after
    oracle-gate passed (which runs after every scan lane), and its
    `deploy-verdict` step resolves both tags and prints, once:
      ==================================================
      DEPLOY VERDICT: {"schema":1,"repo":"ToddGBenson/mykronos","sha":"<sha>",
                       "backend":"sha256:..","frontend":"sha256:..","verdict":"green"}
      ==================================================
    The store is that build's log, read anonymously (ConcourseRead.ps1).

    WHAT IS ACCEPTED, and only this is `clean`:
      - the NEWEST promote build that took the commit succeeded, and its
        plan has a step named deploy-verdict;
      - the NEWEST oracle-gate build that took the commit (the judgement)
        succeeded, ended within 24 hours, and came before that promote. The
        age is the judgement's, not promote's: a promote re-run asks no
        oracle, so it does not renew a day-old verdict, and an oracle-gate
        that fails after promote withdraws it;
      - the log events whose origin is that step's plan id hold exactly one
        DEPLOY VERDICT block (a block any other step printed is not read);
      - the block names this repository, this commit, two sha256 digests and
        verdict green;
      - each digest is the one the newest succeeded publish build for the
        commit printed, exactly once, from its kaniko step.
    Only the pipeline's own code writes those logs, and set-pipeline applies
    it from main. The LAN registry takes anonymous pushes, so an image pushed
    by hand under the tag has a digest no kaniko step printed: it reads
    not-built-by-ci, even after promote is re-run. A build's own RUN output
    printing a second `pushed` line makes two, which is not one.

    STATES. clean, pending (promote, oracle-gate or a publish build is still
    running), unjudged (missing, not-promoted, not-judged, inconsistent,
    stale, not-built-by-ci)
    and unasked (Concourse could not be read, or the sha is not a full one).
    The caller deploys on clean alone.

.NOTES
    ASCII only. Windows PowerShell 5.1 and pwsh 7 both parse it.
#>

. (Join-Path $PSScriptRoot 'ConcourseRead.ps1')

# Pinned, not parameters: the reader answers for this pipeline only.
# backend/tests/test_deploy_verdict_pipeline.py holds these names against the
# pipeline that prints the lines.
$script:DeployVerdictPipeline = 'mykronos'
$script:DeployVerdictRepo = 'ToddGBenson/mykronos'
$script:DeployVerdictJob = 'promote'
$script:DeployVerdictJudgeJob = 'oracle-gate'
$script:DeployVerdictStep = 'deploy-verdict'
$script:DeployVerdictPublishJobs = 'publish-backend,publish-frontend'
$script:DeployVerdictPushStep = 'kaniko'
$script:DeployVerdictBlock = '(?m)^={50}\nDEPLOY VERDICT: ([^\n]*)\n={50}$'
# 24 hours (PO ruling 2026-12-02): a day-old sha is judged again, not deployed
# on an old verdict. DeployVerdict.Tests.ps1 pins it.
$script:DeployVerdictMaxAgeSeconds = 86400

function New-DeployVerdictResult {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure constructor: returns a result object and changes no state.')]
    param([string]$State, [string]$Kind, [string]$Detail, [string]$Backend, [string]$Frontend, [string]$Build)
    return [pscustomobject]@{
        State = $State; Kind = $Kind; Detail = $Detail
        Backend = $Backend; Frontend = $Frontend; Build = $Build
    }
}

function Get-ConcourseStepId {
    <#
        PURE. Every plan id of a task step named -Name, wherever it sits in a
        build plan (do, in_parallel, hooks, try, retry).
    #>
    param($Plan, [Parameter(Mandatory = $true)][string]$Name)
    $ids = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Stack
    if ($null -ne $Plan) { $stack.Push($Plan) }
    $walked = 0
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        $walked++
        if ($walked -gt 200000) { throw 'the build plan is too large to walk' }
        if ($node -is [string] -or $node -is [ValueType]) { continue }
        if ($node -is [System.Collections.IDictionary]) {
            foreach ($v in $node.Values) { if ($null -ne $v) { $stack.Push($v) } }
            continue
        }
        if ($node -is [System.Management.Automation.PSCustomObject]) {
            $task = $node.PSObject.Properties['task']
            $id = $node.PSObject.Properties['id']
            if ($task -and $id -and $null -ne $task.Value -and $task.Value.PSObject.Properties['name'] -and
                [string]$task.Value.name -ceq $Name) {
                $ids.Add([string]$id.Value)
            }
            foreach ($p in $node.PSObject.Properties) { if ($null -ne $p.Value) { $stack.Push($p.Value) } }
            continue
        }
        if ($node -is [System.Collections.IEnumerable]) {
            foreach ($v in $node) { if ($null -ne $v) { $stack.Push($v) } }
        }
    }
    # Enumerated: callers collect it with @(), which an empty list leaves empty.
    return $ids.ToArray()
}

function Get-ConcourseStepLog {
    <#
        PURE. The text the given plan ids wrote, in order, from a build's
        event stream: carriage returns made newlines and terminal colour
        codes removed. $null when the stream holds no log events at all (a
        reaped log); '' when it holds some, none of them from these steps.
    #>
    param([AllowEmptyString()][string]$Events, [string[]]$Origins = @())
    $want = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($o in $Origins) { [void]$want.Add($o) }
    $any = $false
    $text = New-Object System.Text.StringBuilder
    foreach ($line in ($Events -split "`n")) {
        if (-not $line.StartsWith('data:')) { continue }
        if ($line -notmatch '"event"\s*:\s*"log"') { continue }
        $any = $true
        $mentioned = $false
        foreach ($o in $want) { if ($line.Contains($o)) { $mentioned = $true; break } }
        if (-not $mentioned) { continue }
        try {
            $ev = $line.Substring(5).Trim() | ConvertFrom-Json -ErrorAction Stop
        } catch {
            continue
        }
        if ([string]$ev.event -cne 'log' -or $null -eq $ev.data -or $null -eq $ev.data.origin) { continue }
        if (-not $want.Contains([string]$ev.data.origin.id)) { continue }
        [void]$text.Append([string]$ev.data.payload)
    }
    if (-not $any) { return $null }
    $s = $text.ToString().Replace("`r`n", "`n").Replace("`r", "`n")
    return [regex]::Replace($s, '\x1b\[[0-9;?]*[ -/]*[@-~]', '')
}

function Get-DeployVerdictField {
    param($Object, [string]$Name)
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Get-PublishJobDigest {
    <#
        PURE. [TheHub #62970] What CI pushed for -Sha as mykronos-<image>,
        from one publish job's own record: the NEWEST succeeded -Job build
        that took the commit printed, exactly once, from its kaniko step,
          pushed <registry>/mykronos-<image>:<sha> at sha256:<64 hex>
        Returns State, Kind, Detail, Digest and Label (the build). clean only
        with a digest; a -Job build still running for the commit is pending
        (its push would replace the image); anything else is not-built-by-ci.
        One definition for both readers: the stored verdict compares its
        digests with these, and deploy.ps1 without -Fast pulls these.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Sha,
        [Parameter(Mandatory = $true)][string]$Job,
        [object[]]$Builds = @(),
        [Parameter(Mandatory = $true)][scriptblock]$PlanOf,
        [Parameter(Mandatory = $true)][scriptblock]$EventsOf
    )
    $short = $Sha.Substring(0, [Math]::Min(12, $Sha.Length))
    $image = $Job -replace '^publish-', ''
    $byId = @{ Expression = { [long]$_.id } }
    $runs = @(@($Builds | Where-Object { $null -ne $_ -and [string]$_.job_name -ceq $Job }) |
        Sort-Object -Property $byId -Descending)
    $busy = @($runs | Where-Object { [string]$_.status -in @('started', 'pending') })
    if ($busy.Count -gt 0) {
        return [pscustomobject]@{ State = 'pending'; Kind = 'running'; Digest = $null; Label = "$Job #$($busy[0].name)"
            Detail = "$Job #$($busy[0].name) is running for $short again; its push would replace the image it published" }
    }
    $done = @($runs | Where-Object { [string]$_.status -ceq 'succeeded' })
    if ($done.Count -eq 0) {
        return [pscustomobject]@{ State = 'unjudged'; Kind = 'not-built-by-ci'; Digest = $null; Label = $Job
            Detail = "no succeeded $Job build for $short printed the digest it pushed" }
    }
    $pb = $done[0]
    $pl = "$Job #$($pb.name)"
    $pushOrigins = @(Get-ConcourseStepId -Plan (& $PlanOf $pb) -Name $script:DeployVerdictPushStep)
    $pushLog = $null
    if ($pushOrigins.Count -gt 0) {
        $pushLog = Get-ConcourseStepLog -Events ([string](& $EventsOf $pb)) -Origins $pushOrigins
    }
    if ($null -eq $pushLog) {
        return [pscustomobject]@{ State = 'unjudged'; Kind = 'not-built-by-ci'; Digest = $null; Label = $pl
            Detail = "$pl has no kaniko log to say what it pushed" }
    }
    $pattern = '(?m)^pushed \S+/mykronos-' + [regex]::Escape($image) + ':' + [regex]::Escape($Sha) + ' at (sha256:[0-9a-f]{64})$'
    $lines = [regex]::Matches($pushLog, $pattern)
    if ($lines.Count -ne 1) {
        return [pscustomobject]@{ State = 'unjudged'; Kind = 'not-built-by-ci'; Digest = $null; Label = $pl
            Detail = ("$pl's kaniko step printed $($lines.Count) pushed lines for mykronos-${image}:${short}; exactly one " +
                "says what CI pushed (a build from before TheHub #62424 prints none)") }
    }
    return [pscustomobject]@{ State = 'clean'; Kind = 'published'; Digest = $lines[0].Groups[1].Value; Label = $pl
        Detail = "$pl pushed mykronos-${image}:$short at $($lines[0].Groups[1].Value)" }
}

function Get-DeployVerdictClassification {
    <#
        PURE. Classifies what Concourse holds about -Sha. -Builds are the
        builds that took the commit's source version (input_to); -PlanOf and
        -EventsOf read one build's plan and event stream. A read that throws
        is not caught here: the caller turns it into `unasked`.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Sha,
        [object[]]$Builds = @(),
        [Parameter(Mandatory = $true)][scriptblock]$PlanOf,
        [Parameter(Mandatory = $true)][scriptblock]$EventsOf,
        [double]$NowEpoch = 0,
        [double]$MaxAgeSeconds = 86400
    )
    if ($NowEpoch -le 0) { $NowEpoch = [double][DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
    $short = $Sha.Substring(0, [Math]::Min(12, $Sha.Length))
    $byId = @{ Expression = { [long]$_.id } }
    $all = @($Builds | Where-Object { $null -ne $_ })

    $promotes = @($all | Where-Object { [string]$_.job_name -ceq $script:DeployVerdictJob } |
        Sort-Object -Property $byId -Descending)
    if ($promotes.Count -eq 0) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'missing' -Detail ("no promote build has taken $short; the verdict is " +
            "printed by promote, which runs after oracle-gate passed"))
    }
    $p = $promotes[0]
    $label = "promote #$($p.name)"
    $status = [string]$p.status
    if ($status -in @('started', 'pending')) {
        return (New-DeployVerdictResult -State 'pending' -Kind 'running' -Detail "$label is still running for $short" -Build $label)
    }
    if ($status -in @('failed', 'errored', 'aborted')) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'not-promoted' -Detail ("$label $status for ${short}: no verdict is " +
            "stored for a commit promote did not pass") -Build $label)
    }
    if ($status -cne 'succeeded') {
        return (New-DeployVerdictResult -State 'unasked' -Kind 'unreadable' -Detail "$label has status '$status', which this reader does not know" -Build $label)
    }

    $origins = @(Get-ConcourseStepId -Plan (& $PlanOf $p) -Name $script:DeployVerdictStep)
    if ($origins.Count -eq 0) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'missing' -Detail ($label + ' has no `deploy-verdict` step ' +
            '(a pipeline from before TheHub #62424)') -Build $label)
    }
    $log = Get-ConcourseStepLog -Events ([string](& $EventsOf $p)) -Origins $origins
    if ($null -eq $log) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'missing' -Detail "$label's log has no log events (reaped, or never written)" -Build $label)
    }
    $blocks = [regex]::Matches($log, $script:DeployVerdictBlock)
    if ($blocks.Count -ne 1) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'missing' -Detail ("$label's deploy-verdict step printed " +
            "$($blocks.Count) DEPLOY VERDICT blocks; exactly one is a verdict") -Build $label)
    }
    try {
        $block = $blocks[0].Groups[1].Value | ConvertFrom-Json -ErrorAction Stop
    } catch {
        $block = $null
    }
    if ($null -eq $block -or $block -isnot [System.Management.Automation.PSCustomObject]) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'inconsistent' -Detail "$label's DEPLOY VERDICT block is not a JSON object" -Build $label)
    }
    $schema = Get-DeployVerdictField -Object $block -Name 'schema'
    $repo = [string](Get-DeployVerdictField -Object $block -Name 'repo')
    $named = [string](Get-DeployVerdictField -Object $block -Name 'sha')
    $verdict = [string](Get-DeployVerdictField -Object $block -Name 'verdict')
    $digests = @{
        backend  = [string](Get-DeployVerdictField -Object $block -Name 'backend')
        frontend = [string](Get-DeployVerdictField -Object $block -Name 'frontend')
    }
    $problem = $null
    if (-not (($schema -is [int] -or $schema -is [long]) -and $schema -eq 1)) {
        $problem = "the block's schema is '$schema', not 1"
    } elseif ($repo -cne $script:DeployVerdictRepo) {
        $problem = "the block names repo '$repo', not $($script:DeployVerdictRepo)"
    } elseif ($named -cne $Sha) {
        $problem = "the block names commit '$named', not $Sha"
    } elseif ($digests.backend -cnotmatch '^sha256:[0-9a-f]{64}$') {
        $problem = "the block's backend '$($digests.backend)' is not a sha256 digest"
    } elseif ($digests.frontend -cnotmatch '^sha256:[0-9a-f]{64}$') {
        $problem = "the block's frontend '$($digests.frontend)' is not a sha256 digest"
    } elseif ($verdict -cne 'green') {
        $problem = "the block's verdict '$verdict' is not green"
    }
    if ($problem) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'inconsistent' -Detail "${label}: $problem" -Build $label)
    }
    $ended = $p.end_time
    if ($null -eq $ended -or [double]$ended -le 0) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'inconsistent' -Detail "$label succeeded with no end time" -Build $label)
    }

    # The judgement (review B2 on #1248): the age and the green are
    # oracle-gate's, not promote's. promote re-runs without asking the oracle,
    # so its own clock would let a re-run reset the 24 hours. The newest
    # oracle-gate build for the commit must have passed, ended within the max
    # age, and come before the promote that printed the block.
    $judges = @($all | Where-Object { [string]$_.job_name -ceq $script:DeployVerdictJudgeJob } |
        Sort-Object -Property $byId -Descending)
    if ($judges.Count -eq 0) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'missing' -Detail ("no oracle-gate build has judged $short; " +
            "a verdict stands on that judgement") -Build $label)
    }
    $j = $judges[0]
    $judge = "oracle-gate #$($j.name)"
    $jStatus = [string]$j.status
    if ($jStatus -in @('started', 'pending')) {
        return (New-DeployVerdictResult -State 'pending' -Kind 'running' -Detail "$judge is judging $short again" -Build $label)
    }
    if ($jStatus -in @('failed', 'errored', 'aborted')) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'not-judged' -Detail ("$judge $jStatus for ${short}: the newest " +
            "judgement did not pass, so $label's verdict is not deployed") -Build $label)
    }
    if ($jStatus -cne 'succeeded') {
        return (New-DeployVerdictResult -State 'unasked' -Kind 'unreadable' -Detail "$judge has status '$jStatus', which this reader does not know" -Build $label)
    }
    if ([long]$j.id -gt [long]$p.id) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'stale' -Detail ("$judge judged $short again after $label printed " +
            "its verdict; a verdict follows the newest judgement (run promote again)") -Build $label)
    }
    $judgedAt = $j.end_time
    if ($null -eq $judgedAt -or [double]$judgedAt -le 0) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'inconsistent' -Detail "$judge succeeded with no end time" -Build $label)
    }
    $age = $NowEpoch - [double]$judgedAt
    if ($age -gt $MaxAgeSeconds) {
        return (New-DeployVerdictResult -State 'unjudged' -Kind 'stale' -Detail ("$judge judged $short $([int]($age / 3600)) hour(s) " +
            "ago; a judgement older than $([int]($MaxAgeSeconds / 3600)) hours is not deployed, and re-running promote " +
            "does not renew it (re-judge: re-run oracle-gate, then promote)") -Build $label)
    }

    # Provenance: each digest is the one CI's own kaniko step printed.
    $pushedBy = @()
    foreach ($job in ($script:DeployVerdictPublishJobs -split ',')) {
        $image = $job -replace '^publish-', ''
        $want = $digests[$image]
        $pub = Get-PublishJobDigest -Sha $Sha -Job $job -Builds $all -PlanOf $PlanOf -EventsOf $EventsOf
        if ($pub.State -cne 'clean') {
            return (New-DeployVerdictResult -State $pub.State -Kind $pub.Kind -Detail $pub.Detail -Build $label)
        }
        if ($pub.Digest -cne $want) {
            return (New-DeployVerdictResult -State 'unjudged' -Kind 'not-built-by-ci' -Detail ("$($pub.Label) pushed mykronos-$image at " +
                "$($pub.Digest), and the verdict names $want; an image CI did not push is never deployed") -Build $label)
        }
        $pushedBy += $pub.Label
    }
    return (New-DeployVerdictResult -State 'clean' -Kind 'green' -Detail ("$label (deploy-verdict) for ${short}: backend " +
        "$($digests.backend), frontend $($digests.frontend); pushed by $($pushedBy -join ' and ')") `
        -Backend $digests.backend -Frontend $digests.frontend -Build $label)
}

function Get-DeployVerdict {
    <#
        Reads Concourse for -Sha and classifies it. Never throws: anything
        that cannot be read is `unasked`, which the caller refuses.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Sha, [double]$NowEpoch = 0)
    if ("$Sha" -cnotmatch '^[0-9a-f]{40}$') {
        return (New-DeployVerdictResult -State 'unasked' -Kind 'unreadable' -Detail "'$Sha' is not a full lower-case commit sha; a verdict names one commit")
    }
    $short = $Sha.Substring(0, 12)
    try {
        $read = Read-CommitBuild -Sha $Sha
        if ($null -eq $read) {
            return (New-DeployVerdictResult -State 'unjudged' -Kind 'missing' -Detail ("Concourse has no source version for $short in " +
                "pipeline $($script:DeployVerdictPipeline) (not on main yet, or a [skip ci] commit)"))
        }
        $planOf = { param($b) Read-ConcourseJson -Path "/api/v1/builds/$([long]$b.id)/plan" }
        $eventsOf = { param($b) Read-ConcourseEvents -Path "/api/v1/builds/$([long]$b.id)/events" }
        return (Get-DeployVerdictClassification -Sha $Sha -Builds $read.Builds -PlanOf $planOf -EventsOf $eventsOf `
                -NowEpoch $NowEpoch -MaxAgeSeconds $script:DeployVerdictMaxAgeSeconds)
    } catch {
        return (New-DeployVerdictResult -State 'unasked' -Kind 'unreadable' -Detail ("Concourse at $($script:ConcourseReadBase) could not " +
            "be read for ${short}: $($_.Exception.Message)"))
    }
}

function Read-CommitBuild {
    <#
        Every build of pipeline mykronos that took -Sha's source version, as
        .Builds, or $null when Concourse has no source version for it.
        Throws when Concourse cannot be read; the callers turn that into
        unasked.
    #>
    param([Parameter(Mandatory = $true)][string]$Sha)
    $base = "/api/v1/teams/main/pipelines/$($script:DeployVerdictPipeline)/resources/source/versions"
    $versions = @(Read-ConcourseJson -Path ($base + '?filter=ref:' + $Sha) | Where-Object {
            $null -ne $_ -and $null -ne $_.version -and [string]$_.version.ref -ceq $Sha })
    if ($versions.Count -eq 0) { return $null }
    $builds = @()
    $seen = @{}
    foreach ($v in $versions) {
        foreach ($b in @(Read-ConcourseJson -Path "$base/$([long]$v.id)/input_to")) {
            if ($null -eq $b -or $seen.ContainsKey([string]$b.id)) { continue }
            $seen[[string]$b.id] = $true
            $builds += $b
        }
    }
    return [pscustomobject]@{ Builds = $builds }
}

function Get-PublishedDigest {
    <#
        [TheHub #62970] The digests CI's own publish jobs recorded for -Sha:
        what deploy.ps1 pulls when it does not deploy on the stored verdict
        (a forward deploy without -Fast, and -Restore). Never throws. clean
        carries Backend and Frontend; pending, unjudged and unasked carry a
        Detail, and the caller pulls on clean alone.

        Why: a tag names whatever was pushed under it LAST, and the registry
        takes anonymous pushes, so `docker pull <registry>/<image>:<sha>`
        deploys what anyone chose. The digest a publish job's kaniko step
        printed is what CI built from the commit; a tag moved after that
        cannot change it.

        Not the verdict: this names the bytes CI built for the commit, not
        that oracle-gate passed them. The risk gate and the ratchet judge
        the commit, as before; this pins which image they judged.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Sha)
    if ("$Sha" -cnotmatch '^[0-9a-f]{40}$') {
        return (New-DeployVerdictResult -State 'unasked' -Kind 'unreadable' -Detail ("'$Sha' is not a full lower-case commit sha; a " +
            "publish record names one commit"))
    }
    $short = $Sha.Substring(0, 12)
    try {
        $read = Read-CommitBuild -Sha $Sha
        if ($null -eq $read) {
            return (New-DeployVerdictResult -State 'unjudged' -Kind 'missing' -Detail ("Concourse has no source version for $short in " +
                "pipeline $($script:DeployVerdictPipeline) (not on main yet, or a [skip ci] commit), so no publish job recorded a digest"))
        }
        $planOf = { param($b) Read-ConcourseJson -Path "/api/v1/builds/$([long]$b.id)/plan" }
        $eventsOf = { param($b) Read-ConcourseEvents -Path "/api/v1/builds/$([long]$b.id)/events" }
        $digests = @{}
        $by = @()
        foreach ($job in ($script:DeployVerdictPublishJobs -split ',')) {
            $pub = Get-PublishJobDigest -Sha $Sha -Job $job -Builds $read.Builds -PlanOf $planOf -EventsOf $eventsOf
            if ($pub.State -cne 'clean') {
                return (New-DeployVerdictResult -State $pub.State -Kind $pub.Kind -Detail $pub.Detail -Build $pub.Label)
            }
            $digests[($job -replace '^publish-', '')] = $pub.Digest
            $by += $pub.Label
        }
        return (New-DeployVerdictResult -State 'clean' -Kind 'published' -Detail ("$($by -join ' and ') pushed $short as backend " +
            "$($digests.backend), frontend $($digests.frontend)") -Backend $digests.backend -Frontend $digests.frontend `
                -Build ($by -join ' and '))
    } catch {
        return (New-DeployVerdictResult -State 'unasked' -Kind 'unreadable' -Detail ("Concourse at $($script:ConcourseReadBase) could not " +
            "be read for ${short}: $($_.Exception.Message)"))
    }
}
