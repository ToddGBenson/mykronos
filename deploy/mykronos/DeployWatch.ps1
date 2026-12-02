<#
.SYNOPSIS
    The 15-minute watch after a fast deploy, and the switch-back on a breach
    (TheHub #62424, FD-4 of epic 61328). Dot-sourced by deploy.ps1 -Fast.

.DESCRIPTION
    WHAT THE WATCH MEASURES. After the swap has passed its health wait, its
    stamp check and its smoke, 60 samples 15 s apart. Each reads both
    containers (docker's own state, health, restart count and OOM flag), the
    backend's MYKRONOS_BUILD_SHA, one host GET of 127.0.0.1:8100/healthz and
    the backend's uvicorn access log since the smoke. A breach is any of:
      unhealthy           docker's healthcheck says unhealthy (3 x 30 s)
      restarted           a restart since the watch began
      oom_killed          either container was OOM-killed
      container_down      either container not running in 2 samples running
      healthz_unanswered  3 missed GETs of /healthz in a row
      error_rate          >= 5 responses 5xx, >= 10% of >= 20 requests, the
                          health paths left out (one error in a quiet two
                          minutes is not a rate)
      unobservable        4 unreadable samples in a row, or an unreadable
                          last one: a watch that ended blind did not hold
    Another sha in the backend's stamp is `superseded`: someone else deployed,
    and the watch does not fight them.

    WHAT THE SWITCH-BACK DOES. Re-tags the image ids the containers ran
    before the swap as :latest, brings compose up, waits for health and
    confirms BOTH containers: each reports the previous stamp and runs the
    image id it ran before. Anything less is a failed switch-back. No
    registry, no ratchet, no -Restore.

.NOTES
    ASCII only. Windows PowerShell 5.1 and pwsh 7 both parse it.
#>

$script:DeployWatchContainers = @('mykronos-backend', 'mykronos-frontend')
$script:DeployWatchHealthz = 'http://127.0.0.1:8100/healthz'
$script:DeployWatchHealthPaths = @('/healthz', '/api/healthz')

function Test-SameCommit {
    # A stamp and a sha name the same commit when one is a prefix of the other.
    param([string]$A, [string]$B)
    if (-not $A -or -not $B) { return $false }
    $a = $A.ToLowerInvariant()
    $b = $B.ToLowerInvariant()
    return ($a.StartsWith($b) -or $b.StartsWith($a))
}

function New-DeployWatchState {
    # The counters the step carries, with the restart counts of the first
    # readable sample as the baseline.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure constructor: returns a hashtable and changes no state.')]
    param($First)
    $state = @{ Blind = 0; Down = 0; Miss = 0; BaseBackend = $null; BaseFrontend = $null }
    if ($First -and $First.Read) {
        $state.BaseBackend = $First.Backend.Restarts
        $state.BaseFrontend = $First.Frontend.Restarts
    }
    return $state
}

function Step-DeployWatch {
    <#
        PURE. One sample against the watch's state. Returns Verdict
        (continue, breach or superseded), Reason, Detail and the next State.
    #>
    param([Parameter(Mandatory = $true)][hashtable]$State, [Parameter(Mandatory = $true)]$Sample, [string]$Sha)
    $s = @{} + $State
    $out = { param($verdict, $reason, $detail) [pscustomobject]@{ Verdict = $verdict; Reason = $reason; Detail = $detail; State = $s } }

    if (-not $Sample.Read) {
        $s.Blind++
        if ($s.Blind -ge 4) { return (& $out 'breach' 'unobservable' "$($s.Blind) samples in a row could not be read") }
        return (& $out 'continue' $null $null)
    }
    $s.Blind = 0
    if ($null -eq $s.BaseBackend) { $s.BaseBackend = $Sample.Backend.Restarts }
    if ($null -eq $s.BaseFrontend) { $s.BaseFrontend = $Sample.Frontend.Restarts }

    if ($Sample.Sha -and $Sha -and -not (Test-SameCommit $Sample.Sha $Sha)) {
        return (& $out 'superseded' 'superseded' "the backend now reports $($Sample.Sha), not $Sha")
    }
    $boxes = @(@('backend', $Sample.Backend, $s.BaseBackend), @('frontend', $Sample.Frontend, $s.BaseFrontend))
    foreach ($b in $boxes) {
        if ($b[1].OOM) { return (& $out 'breach' 'oom_killed' "mykronos-$($b[0]) was OOM-killed") }
    }
    foreach ($b in $boxes) {
        if ($null -ne $b[1].Restarts -and $null -ne $b[2] -and [int]$b[1].Restarts -gt [int]$b[2]) {
            return (& $out 'breach' 'restarted' "mykronos-$($b[0]) restarted ($($b[2]) -> $($b[1].Restarts))")
        }
    }
    foreach ($b in $boxes) {
        if ($b[1].Health -eq 'unhealthy') { return (& $out 'breach' 'unhealthy' "mykronos-$($b[0]) is unhealthy") }
    }
    $down = @($boxes | Where-Object { $_[1].State -ne 'running' } | ForEach-Object { "mykronos-$($_[0]) $($_[1].State)" })
    if ($down.Count -gt 0) {
        $s.Down++
        if ($s.Down -ge 2) { return (& $out 'breach' 'container_down' (($down -join ', ') + " in $($s.Down) samples running")) }
    } else {
        $s.Down = 0
    }
    if (-not $Sample.HttpOk) {
        $s.Miss++
        if ($s.Miss -ge 3) { return (& $out 'breach' 'healthz_unanswered' "$($script:DeployWatchHealthz) went unanswered $($s.Miss) times in a row") }
    } else {
        $s.Miss = 0
    }
    if ($null -ne $Sample.Requests -and $null -ne $Sample.Errors5xx) {
        $req = [int]$Sample.Requests
        $err = [int]$Sample.Errors5xx
        if ($req -ge 20 -and $err -ge 5 -and ($err / $req) -ge 0.10) {
            return (& $out 'breach' 'error_rate' ("$err of $req backend responses since the smoke were 5xx " +
                "($([math]::Round(100.0 * $err / $req, 1))%)"))
        }
    }
    return (& $out 'continue' $null $null)
}

function Get-AccessLogCounts {
    <#
        PURE. Requests and 5xx responses in uvicorn access-log lines, the
        health paths left out: they are the healthcheck's, and the smoke
        already answered for them.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Returns one record holding two counts, Requests and Errors5xx.')]
    param([AllowEmptyCollection()][string[]]$Lines = @())
    $requests = 0
    $errors = 0
    foreach ($line in $Lines) {
        $m = [regex]::Match("$line", '^INFO:\s+\S+ - "[A-Z]+ (\S+) HTTP/[0-9.]+" (\d{3})\b')
        if (-not $m.Success) { continue }
        $path = $m.Groups[1].Value.Split('?')[0]
        if ($script:DeployWatchHealthPaths -contains $path) { continue }
        $requests++
        if ([int]$m.Groups[2].Value -ge 500) { $errors++ }
    }
    return [pscustomobject]@{ Requests = $requests; Errors5xx = $errors }
}

function Get-DeployWatchSample {
    # One reading of the host. Never throws; what it cannot read it says.
    param([DateTime]$Since = [DateTime]::UtcNow)
    $boxes = @{}
    $read = 0
    foreach ($name in $script:DeployWatchContainers) {
        $box = [pscustomobject]@{ State = 'missing'; Health = 'none'; Restarts = $null; OOM = $false }
        try {
            $line = docker inspect -f '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}|{{.State.OOMKilled}}' $name 2>$null
            if ($LASTEXITCODE -eq 0 -and $line) {
                $f = "$(@($line)[0])".Trim().Split('|')
                if ($f.Count -eq 4) {
                    $box = [pscustomobject]@{ State = $f[0]; Health = $f[1]; Restarts = [int]$f[2]; OOM = ($f[3] -eq 'true') }
                    $read++
                }
            }
        } catch {
            Write-Verbose "watch: $name not read: $($_.Exception.Message)"
        }
        $boxes[$name] = $box
    }
    $sha = $null
    try {
        $envLines = docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' mykronos-backend 2>$null
        if ($LASTEXITCODE -eq 0) {
            foreach ($l in @($envLines)) { if ("$l" -match '^MYKRONOS_BUILD_SHA=(.*)$') { $sha = $Matches[1].Trim() } }
        }
    } catch {
        Write-Verbose "watch: stamp not read: $($_.Exception.Message)"
    }
    $httpOk = $false
    try {
        $r = Invoke-WebRequest -Uri $script:DeployWatchHealthz -UseBasicParsing -TimeoutSec 10
        $httpOk = ([int]$r.StatusCode -eq 200)
    } catch {
        $httpOk = $false
    }
    $requests = $null
    $errors = $null
    try {
        $logs = @(docker logs --since $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') mykronos-backend 2>&1 |
                ForEach-Object { "$_" })
        if ($LASTEXITCODE -eq 0) {
            $c = Get-AccessLogCounts -Lines $logs
            $requests = $c.Requests
            $errors = $c.Errors5xx
        }
    } catch {
        Write-Verbose "watch: access log not read: $($_.Exception.Message)"
    }
    return [pscustomobject]@{
        Read = ($read -gt 0); Backend = $boxes['mykronos-backend']; Frontend = $boxes['mykronos-frontend']
        Sha = $sha; HttpOk = $httpOk; Requests = $requests; Errors5xx = $errors
    }
}

function Invoke-DeployWatch {
    <#
        A baseline sample, then -Samples samples -IntervalSeconds apart, each
        stepped. Returns Verdict held, breach or superseded, with Reason,
        Detail and the number of samples judged.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Sha,
        [int]$Samples = 60,
        [int]$IntervalSeconds = 15,
        [DateTime]$Since = [DateTime]::UtcNow,
        [scriptblock]$Sampler = $null,
        [scriptblock]$Sleep = $null,
        [scriptblock]$Report = $null
    )
    # Not a closure: GetNewClosure() runs in a module of its own, which cannot
    # see this script's functions. Invoked with &, it reads $sinceAt from here.
    $sinceAt = $Since
    if (-not $Sampler) { $Sampler = { Get-DeployWatchSample -Since $sinceAt } }
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    if (-not $Report) { $Report = { param($line) Write-Host $line -ForegroundColor DarkGray } }
    $minutes = [math]::Round($Samples * $IntervalSeconds / 60.0, 1)
    & $Report ("Watching $Sha for $minutes minutes: $Samples samples $IntervalSeconds s apart; a breach switches back.")
    $state = New-DeployWatchState -First (& $Sampler)
    $last = $null
    for ($i = 1; $i -le $Samples; $i++) {
        & $Sleep $IntervalSeconds
        $last = & $Sampler
        $step = Step-DeployWatch -State $state -Sample $last -Sha $Sha
        $state = $step.State
        if ($step.Verdict -ne 'continue') {
            return [pscustomobject]@{ Verdict = $step.Verdict; Reason = $step.Reason; Detail = $step.Detail; Samples = $i }
        }
        if ($i % 15 -eq 0 -and $i -lt $Samples) {
            & $Report ("  watch: $i of $Samples samples, $([math]::Round($i * $IntervalSeconds / 60.0, 1)) minutes, no breach")
        }
    }
    if ($last -and -not $last.Read) {
        return [pscustomobject]@{ Verdict = 'breach'; Reason = 'unobservable'; Samples = $Samples
            Detail = 'the last sample could not be read, so the watch cannot say it held' }
    }
    return [pscustomobject]@{ Verdict = 'held'; Reason = $null; Detail = "$Samples samples, no breach"; Samples = $Samples }
}

function Get-SwitchBackImage {
    # The image ids the running containers use, or $null if either cannot be read.
    $ids = @{}
    foreach ($name in $script:DeployWatchContainers) {
        $id = $null
        try { $id = docker inspect -f '{{.Image}}' $name 2>$null } catch { $id = $null }
        $id = "$(@($id)[0])".Trim()
        if ($LASTEXITCODE -ne 0 -or $id -cnotmatch '^sha256:[0-9a-f]{64}$') { return $null }
        $ids[$name] = $id
    }
    return [pscustomobject]@{ Backend = $ids['mykronos-backend']; Frontend = $ids['mykronos-frontend'] }
}

function Wait-DeployHealthy {
    <#
        Both containers healthy within -Rounds x -IntervalSeconds (3 minutes
        by default). A frontend compose left `created` is started once
        (2026-10-22). Counted in rounds, not by the clock, so a test that
        stubs the sleep does not spin.
    #>
    param([int]$Rounds = 18, [int]$IntervalSeconds = 10)
    $backend = $null
    $frontend = $null
    $started = $false
    for ($i = 0; $i -lt $Rounds; $i++) {
        Start-Sleep -Seconds $IntervalSeconds
        $backend = "$(docker inspect -f '{{.State.Health.Status}}' mykronos-backend 2>$null)".Trim()
        $frontend = "$(docker inspect -f '{{.State.Health.Status}}' mykronos-frontend 2>$null)".Trim()
        if ($backend -eq 'healthy' -and $frontend -eq 'healthy') { break }
        if (-not $started -and $frontend -ne 'healthy') {
            $state = "$(docker inspect -f '{{.State.Status}}' mykronos-frontend 2>$null)".Trim()
            if ($state -eq 'created') {
                Write-Host '  frontend was created but never started; starting it once' -ForegroundColor Yellow
                docker start mykronos-frontend | Out-Null
                $started = $true
            }
        }
    }
    return [pscustomobject]@{
        Ok = ($backend -eq 'healthy' -and $frontend -eq 'healthy')
        Detail = "backend=$backend frontend=$frontend"
    }
}

function Test-DeploySmoke {
    # The host's own GET of the backend's /healthz: 200 within three tries.
    param([int]$Tries = 3)
    $why = $null
    for ($i = 0; $i -lt $Tries; $i++) {
        if ($i -gt 0) { Start-Sleep -Seconds 5 }
        try {
            $r = Invoke-WebRequest -Uri $script:DeployWatchHealthz -UseBasicParsing -TimeoutSec 10
            if ([int]$r.StatusCode -eq 200) { return [pscustomobject]@{ Ok = $true; Detail = "$($script:DeployWatchHealthz) 200" } }
            $why = "HTTP $([int]$r.StatusCode)"
        } catch {
            $why = $_.Exception.Message
        }
    }
    return [pscustomobject]@{ Ok = $false; Detail = "$($script:DeployWatchHealthz) did not answer 200 in $Tries tries: $why" }
}

function Get-BackendStamp {
    return (Get-ContainerStamp -Name 'mykronos-backend')
}

function Get-ContainerStamp {
    # The MYKRONOS_BUILD_SHA a container's image carries, or $null.
    param([Parameter(Mandatory = $true)][string]$Name)
    $found = $null
    try {
        $lines = docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $Name 2>$null
        if ($LASTEXITCODE -eq 0) {
            foreach ($l in @($lines)) { if ("$l" -match '^MYKRONOS_BUILD_SHA=(.*)$') { $found = $Matches[1].Trim() } }
        }
    } catch {
        $found = $null
    }
    return $found
}

function Invoke-DeploySwitchBack {
    <#
        Puts back the images that ran before the swap: re-tags their ids as
        :latest, brings compose up, waits for health and confirms both
        containers by stamp and by image id. Returns Ok and Detail; never
        throws.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$BackendImage,
        [Parameter(Mandatory = $true)][string]$FrontendImage,
        [Parameter(Mandatory = $true)][string]$PreviousSha,
        [Parameter(Mandatory = $true)][string]$EnvFile,
        [Parameter(Mandatory = $true)][string]$ComposeDir
    )
    foreach ($pair in @(@($BackendImage, 'mykronos-backend:latest'), @($FrontendImage, 'mykronos-frontend:latest'))) {
        docker tag $pair[0] $pair[1]
        if ($LASTEXITCODE -ne 0) {
            return [pscustomobject]@{ Ok = $false; Detail = "could not re-tag $($pair[0]) as $($pair[1])" }
        }
    }
    Push-Location $ComposeDir
    try {
        docker compose --env-file $EnvFile up -d
        if ($LASTEXITCODE -ne 0) { return [pscustomobject]@{ Ok = $false; Detail = 'docker compose up failed on the switch-back' } }
    } finally {
        Pop-Location
    }
    $health = Wait-DeployHealthy
    if (-not $health.Ok) {
        return [pscustomobject]@{ Ok = $false; Detail = "the previous images did not become healthy ($($health.Detail))" }
    }
    # Both containers, as the way in confirms both (review B3 on #1248): a
    # backend back on the previous sha beside a frontend still on the new one
    # is a half switch-back, and a half switch-back failed. The stamp says
    # which commit; the image id, read the same way it was read before the
    # swap, says it is exactly the image that ran then.
    $stamp = Get-BackendStamp
    if (-not (Test-SameCommit $stamp $PreviousSha)) {
        return [pscustomobject]@{ Ok = $false; Detail = "the backend reports '$stamp', not $PreviousSha, after the switch-back" }
    }
    $frontStamp = Get-ContainerStamp -Name 'mykronos-frontend'
    if (-not (Test-SameCommit $frontStamp $PreviousSha)) {
        return [pscustomobject]@{ Ok = $false; Detail = ("mykronos-frontend reports '$frontStamp', not $PreviousSha, after the " +
                "switch-back: only the backend went back") }
    }
    foreach ($pair in @(@('mykronos-backend', $BackendImage), @('mykronos-frontend', $FrontendImage))) {
        $id = $null
        try { $id = docker inspect -f '{{.Image}}' $pair[0] 2>$null } catch { $id = $null }
        $id = "$(@($id)[0])".Trim()
        if ($LASTEXITCODE -ne 0 -or -not $id) {
            return [pscustomobject]@{ Ok = $false; Detail = "$($pair[0])'s image id could not be read after the switch-back" }
        }
        if ($id -cne $pair[1]) {
            return [pscustomobject]@{ Ok = $false; Detail = "$($pair[0]) runs image $id, not the previous $($pair[1]), after the switch-back" }
        }
    }
    return [pscustomobject]@{ Ok = $true; Detail = ("running $stamp again on both containers, the previous image ids, " +
            "healthy ($($health.Detail))") }
}
