<#
.SYNOPSIS
    The 15-minute watch after a fast deploy, and the switch-back on a breach
    (TheHub #62424, FD-4 of epic 61328). Dot-sourced by deploy.ps1 -Fast,
    and by deploy.ps1 -Restore when it resumes (TheHub #63047).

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

    THE SWAP RUNS THE VERDICT'S IMAGES (TheHub #63054, N1). Before the smoke,
    Test-SwapImage compares each container's .Image (the local image id)
    with the id Get-PulledImageId read for the image its verdict digest
    pulled. A manifest digest is never compared with .Image: they differ.

    A CONTAINER COMPOSE ONLY CREATED (TheHub #63047, incident #37835). The
    frontend's depends_on waits for the backend's health; when compose gives
    up on it, compose up exits non-zero having recreated the backend and only
    CREATED the frontend. The switch-back used to stop there, before the
    health wait that starts a created frontend, and left the UI down. Now a
    compose exit is not the verdict: a container left `created` on the very
    image id it must run is started, and then both are judged as before. A
    failure names each container with its state, health, stamp and image.

    THE RESUME (TheHub #63047). When the switch-back still leaves a container
    unstarted, `deploy.ps1 -Restore` finds the backend already on the sha the
    failed deploy replaced and, instead of refusing, resumes: it starts the
    containers on that sha that are not running and recreates an absent one
    from a :latest that carries it (Get-RestoreResumePlan,
    Invoke-RestoreResume). Anything on another sha refuses: a resume never
    moves forward and never touches a third sha.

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

function Get-PulledImageId {
    # [TheHub #63054, N1] The local image id (sha256:<64 hex>, the config
    # digest) of the image a by-digest pull brought, or $null. It is what a
    # container's .Image reads; the registry's manifest digest is not.
    param([Parameter(Mandatory = $true)][string]$Ref)
    $id = $null
    try { $id = docker image inspect -f '{{.Id}}' $Ref 2>$null } catch { $id = $null }
    $id = "$(@($id)[0])".Trim()
    if ($LASTEXITCODE -ne 0 -or $id -cnotmatch '^sha256:[0-9a-f]{64}$') { return $null }
    return $id
}

function Test-SwapImage {
    <#
        [TheHub #63054, N1] After the swap: does each container run exactly
        the image its verdict digest pulled? -Want maps each container to
        the id Get-PulledImageId read. Ok, or not Ok with Reason 'digest'
        and a Detail naming the container: another image, an id docker
        cannot read, or no pulled id to compare with. Never throws.
    #>
    param([Parameter(Mandatory = $true)][hashtable]$Want)
    $no = { param([string]$Why) [pscustomobject]@{ Ok = $false; Reason = 'digest'; Detail = $Why } }
    foreach ($name in $script:DeployWatchContainers) {
        $expected = "$($Want[$name])"
        if ($expected -cnotmatch '^sha256:[0-9a-f]{64}$') {
            return (& $no "no image id was read for $name's verdict digest to compare with")
        }
        $id = $null
        try { $id = docker inspect -f '{{.Image}}' $name 2>$null } catch { $id = $null }
        $id = "$(@($id)[0])".Trim()
        if ($LASTEXITCODE -ne 0 -or $id -cnotmatch '^sha256:[0-9a-f]{64}$') {
            return (& $no "$name's image id could not be read after the swap")
        }
        if ($id -cne $expected) {
            return (& $no "$name runs image $id, not $expected, the image its verdict digest pulled")
        }
    }
    return [pscustomobject]@{ Ok = $true; Reason = $null
        Detail = 'both containers run the images the verdict digests name' }
}

function Wait-DeployHealthy {
    <#
        Both containers healthy within -Rounds x -IntervalSeconds (3 minutes
        by default). A frontend compose left `created` is started once
        (2026-10-22). Counted in rounds, not by the clock, so a test that
        stubs the sleep does not spin. -FrontendImage (the switch-back, TheHub
        #63047): started only when it was created on that image id.
    #>
    param([int]$Rounds = 18, [int]$IntervalSeconds = 10, [string]$FrontendImage = '')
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
            if ($state -eq 'created' -and $FrontendImage) {
                $id = "$(docker inspect -f '{{.Image}}' mykronos-frontend 2>$null)".Trim()
                if ($id -cne $FrontendImage) { $state = "created on $id" }
            }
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

function Get-ContainerBox {
    # [TheHub #63047] One container as the switch-back and the resume see it:
    # whether docker knows it, its state and health, the image id it runs
    # and the MYKRONOS_BUILD_SHA it carries. Never throws; a container docker
    # cannot inspect is absent.
    param([Parameter(Mandatory = $true)][string]$Name)
    $box = [pscustomobject]@{ Name = $Name; Exists = $false; State = 'absent'; Health = 'none'; Image = $null; Stamp = $null }
    try {
        $line = docker inspect -f '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.Image}}' $Name 2>$null
        if ($LASTEXITCODE -eq 0 -and $line) {
            $f = "$(@($line)[0])".Trim().Split('|')
            if ($f.Count -eq 3) {
                $box.Exists = $true
                $box.State = $f[0]
                $box.Health = $f[1]
                $box.Image = $f[2]
            }
        }
    } catch {
        Write-Verbose "box: $Name not read: $($_.Exception.Message)"
    }
    if ($box.Exists) { $box.Stamp = Get-ContainerStamp -Name $Name }
    return $box
}

function Format-ContainerBox {
    # "mykronos-frontend created (health none) on 11c9b4a4bbbb, image sha256:222222222222"
    param([object[]]$Boxes)
    $parts = foreach ($b in @($Boxes)) {
        if (-not $b.Exists) { "$($b.Name) absent"; continue }
        $stamp = $(if ($b.Stamp) { $b.Stamp.Substring(0, [Math]::Min(12, $b.Stamp.Length)) } else { 'no stamp' })
        $image = $(if ($b.Image) { $b.Image.Substring(0, [Math]::Min(19, $b.Image.Length)) } else { 'no image' })
        "$($b.Name) $($b.State) (health $($b.Health)) on $stamp, image $image"
    }
    return ($parts -join '; ')
}

function Start-CreatedContainer {
    <#
        [TheHub #63047] Starts, once, each container that compose left
        `created` on exactly the image id it must run (-Want: name -> id).
        A created container on any other image is left alone, to be named.
        Returns the names it started.
    #>
    param([Parameter(Mandatory = $true)][hashtable]$Want)
    $started = @()
    foreach ($name in $script:DeployWatchContainers) {
        $box = Get-ContainerBox -Name $name
        if ($box.State -ne 'created' -or -not $Want[$name] -or $box.Image -cne $Want[$name]) { continue }
        Write-Host "  $name was created but never started, on the image it must run; starting it" -ForegroundColor Yellow
        docker start $name | Out-Null
        if ($LASTEXITCODE -eq 0) { $started += $name }
    }
    return $started
}

function Invoke-DeploySwitchBack {
    <#
        Puts back the images that ran before the swap: re-tags their ids as
        :latest, brings compose up, starts a container compose left created
        on its previous image (TheHub #63047), waits for health and confirms
        both containers by stamp and by image id. Returns Ok and Detail; a
        failure after compose up names each container's state. Never throws.
        -PreviousFrontendSha is the frontend's own stamp before the swap
        (D2); without it the frontend is held to -PreviousSha, as before,
        and given empty (an image with no stamp) the image id alone decides.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$BackendImage,
        [Parameter(Mandatory = $true)][string]$FrontendImage,
        [Parameter(Mandatory = $true)][string]$PreviousSha,
        [AllowEmptyString()][AllowNull()][string]$PreviousFrontendSha,
        [Parameter(Mandatory = $true)][string]$EnvFile,
        [Parameter(Mandatory = $true)][string]$ComposeDir
    )
    foreach ($pair in @(@($BackendImage, 'mykronos-backend:latest'), @($FrontendImage, 'mykronos-frontend:latest'))) {
        docker tag $pair[0] $pair[1]
        if ($LASTEXITCODE -ne 0) {
            return [pscustomobject]@{ Ok = $false; Detail = "could not re-tag $($pair[0]) as $($pair[1])" }
        }
    }
    $frontWant = $(if ($PSBoundParameters.ContainsKey('PreviousFrontendSha')) { $PreviousFrontendSha } else { $PreviousSha })
    $composeCode = 0
    Push-Location $ComposeDir
    try {
        docker compose --env-file $EnvFile up -d
        $composeCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    # [TheHub #63047] Not the verdict: compose can exit non-zero having
    # recreated the backend and only created the frontend (incident #37835).
    # What the containers then run is.
    $started = @(Start-CreatedContainer -Want @{ 'mykronos-backend' = $BackendImage; 'mykronos-frontend' = $FrontendImage })
    $notes = @()
    if ($composeCode -ne 0) { $notes += "docker compose up exited $composeCode on the switch-back" }
    if ($started.Count -gt 0) { $notes += "started $($started -join ', '), which compose left created" }
    $fail = {
        param([string]$Why)
        $now = Format-ContainerBox -Boxes @(foreach ($n in $script:DeployWatchContainers) { Get-ContainerBox -Name $n })
        [pscustomobject]@{ Ok = $false; Detail = ((@($Why) + $notes) -join '; ') + ". Now: $now" }
    }
    $health = Wait-DeployHealthy -FrontendImage $FrontendImage
    if (-not $health.Ok) {
        return (& $fail "the previous images did not become healthy ($($health.Detail))")
    }
    # Both containers, as the way in confirms both (review B3 on #1248): a
    # backend back on the previous sha beside a frontend still on the new one
    # is a half switch-back, and a half switch-back failed. The stamp says
    # which commit; the image id, read the same way it was read before the
    # swap, says it is exactly the image that ran then.
    $stamp = Get-BackendStamp
    $frontStamp = Get-ContainerStamp -Name 'mykronos-frontend'
    if (-not (Test-SameCommit $stamp $PreviousSha)) {
        return (& $fail "the backend reports '$stamp', not $PreviousSha, after the switch-back")
    }
    # [TheHub #63047, D2] The frontend against its OWN stamp from before the
    # swap, not the backend's sha.
    if ($frontWant) {
        if (-not (Test-SameCommit $frontStamp $frontWant)) {
            return (& $fail ("mykronos-frontend reports '$frontStamp', not $frontWant, after the " +
                    "switch-back: only the backend went back"))
        }
    }
    foreach ($pair in @(@('mykronos-backend', $BackendImage), @('mykronos-frontend', $FrontendImage))) {
        $id = $null
        try { $id = docker inspect -f '{{.Image}}' $pair[0] 2>$null } catch { $id = $null }
        $id = "$(@($id)[0])".Trim()
        if ($LASTEXITCODE -ne 0 -or -not $id) {
            return (& $fail "$($pair[0])'s image id could not be read after the switch-back")
        }
        if ($id -cne $pair[1]) {
            return (& $fail "$($pair[0]) runs image $id, not the previous $($pair[1]), after the switch-back")
        }
    }
    # [TheHub #63047, review F4] Each container's own stamp: the frontend's
    # can legitimately differ from the backend's.
    $shortBack = "$stamp".Substring(0, [Math]::Min(12, "$stamp".Length))
    $shortFront = "$frontStamp".Substring(0, [Math]::Min(12, "$frontStamp".Length))
    # [review N3] A frontend image with no stamp has nothing to show: say so.
    if (-not $shortFront) { $shortFront = '(no stamp)' }
    $done = "mykronos-backend on $shortBack and mykronos-frontend on $shortFront again, the previous image ids, healthy ($($health.Detail))"
    if ($notes.Count -gt 0) { $done += "; $($notes -join '; ')" }
    return [pscustomobject]@{ Ok = $true; Detail = $done }
}

function Get-RestoreResumePlan {
    <#
        PURE. [TheHub #63047] Whether a -Restore may RESUME instead of
        refusing, once the ledger has bound it to -Previous (the sha the most
        recent deploy replaced) and the backend already runs that sha.
          Boxes         Get-ContainerBox for each container
          LatestStamps  name -> the MYKRONOS_BUILD_SHA its :latest carries
                        (only an absent container needs one)
        Every container must be absent, or on -Previous exactly (its stamp,
        the full sha). One on -Previous that is created or exited is started;
        an absent one is recreated from :latest, only when :latest carries
        -Previous; one running on -Previous is left alone. Anything else (a
        container on the failed sha or a third one, a stamp that cannot be
        read, a state like restarting or paused, a :latest on another sha)
        refuses: a resume never moves forward and never touches another sha.
        All running on -Previous refuses too: there is nothing to resume.
        Returns Ok, Start, Recreate, Reason.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Previous,
        [Parameter(Mandatory = $true)][object[]]$Boxes,
        [hashtable]$LatestStamps = @{}
    )
    $want = $Previous.ToLowerInvariant()
    $short = $want.Substring(0, [Math]::Min(12, $want.Length))
    $no = { param($why) [pscustomobject]@{ Ok = $false; Start = @(); Recreate = @(); Reason = $why } }
    $start = @()
    $recreate = @()
    foreach ($b in $Boxes) {
        if (-not $b.Exists) {
            $latest = "$($LatestStamps[$b.Name])".ToLowerInvariant()
            if ($latest -cne $want) {
                $shown = $(if ($latest) { $latest.Substring(0, [Math]::Min(12, $latest.Length)) } else { 'no readable stamp' })
                return (& $no "$($b.Name) is absent and $($b.Name):latest carries $shown, not ${short}: it would be recreated on another sha")
            }
            $recreate += $b.Name
            continue
        }
        $stamp = "$($b.Stamp)".ToLowerInvariant()
        if ($stamp -cne $want) {
            $shown = $(if ($stamp) { $stamp.Substring(0, [Math]::Min(12, $stamp.Length)) } else { 'no readable stamp' })
            return (& $no "$($b.Name) is $($b.State) on $shown, not ${short}: a resume never moves a container forward or to another sha")
        }
        switch ($b.State) {
            'running' { }
            'created' { $start += $b.Name }
            'exited' { $start += $b.Name }
            default { return (& $no "$($b.Name) is $($b.State) on ${short}: a resume starts only a created or exited container") }
        }
    }
    if ($start.Count -eq 0 -and $recreate.Count -eq 0) {
        return (& $no "every container already runs ${short}: there is nothing to restore or resume")
    }
    return [pscustomobject]@{ Ok = $true; Start = $start; Recreate = $recreate; Reason = $null }
}

function Get-ImageStamp {
    # The MYKRONOS_BUILD_SHA an image carries, or $null.
    param([Parameter(Mandatory = $true)][string]$Ref)
    $found = $null
    try {
        $lines = docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $Ref 2>$null
        if ($LASTEXITCODE -eq 0) {
            foreach ($l in @($lines)) { if ("$l" -match '^MYKRONOS_BUILD_SHA=(.*)$') { $found = $Matches[1].Trim() } }
        }
    } catch {
        $found = $null
    }
    return $found
}

function Read-RestoreResumePlan {
    # [TheHub #63047] Get-RestoreResumePlan over what this host runs now.
    param([Parameter(Mandatory = $true)][string]$Previous)
    $boxes = @(foreach ($n in $script:DeployWatchContainers) { Get-ContainerBox -Name $n })
    $latest = @{}
    foreach ($b in $boxes) { if (-not $b.Exists) { $latest[$b.Name] = Get-ImageStamp -Ref "$($b.Name):latest" } }
    $plan = Get-RestoreResumePlan -Previous $Previous -Boxes $boxes -LatestStamps $latest
    $plan | Add-Member -NotePropertyName Boxes -NotePropertyValue $boxes
    return $plan
}

function Invoke-RestoreResume {
    <#
        [TheHub #63047] The resume itself, under the deploy lock. Reads the
        host again and re-plans (it may have moved since the check before the
        lock); changes nothing unless the plan still holds. Starts the
        containers the plan names, recreates an absent one with
        `compose up -d --no-deps <service>` (and starts it if compose left it
        created), waits for health and confirms each container runs -Previous.
        Returns Ok, Detail, Start, Recreate. Never pulls, never re-tags.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Previous,
        [Parameter(Mandatory = $true)][string]$EnvFile,
        [Parameter(Mandatory = $true)][string]$ComposeDir
    )
    $plan = Read-RestoreResumePlan -Previous $Previous
    $result = { param($ok, $why)
        $now = Format-ContainerBox -Boxes @(foreach ($n in $script:DeployWatchContainers) { Get-ContainerBox -Name $n })
        [pscustomobject]@{ Ok = $ok; Detail = "$why. Now: $now"; Start = $plan.Start; Recreate = $plan.Recreate }
    }
    if (-not $plan.Ok) {
        return (& $result $false "nothing was changed: $($plan.Reason)")
    }
    foreach ($name in $plan.Start) {
        Write-Host "  starting $name, on $Previous" -ForegroundColor Yellow
        docker start $name | Out-Null
        if ($LASTEXITCODE -ne 0) { return (& $result $false "docker start $name failed") }
    }
    if ($plan.Recreate.Count -gt 0) {
        $services = @($plan.Recreate | ForEach-Object { $_ -replace '^mykronos-', '' })
        Write-Host "  recreating $($plan.Recreate -join ', ') from :latest, on $Previous" -ForegroundColor Yellow
        Push-Location $ComposeDir
        try {
            docker compose --env-file $EnvFile up -d --no-deps @services
        } finally {
            Pop-Location
        }
        foreach ($name in $plan.Recreate) {
            $box = Get-ContainerBox -Name $name
            if ($box.State -eq 'created' -and "$($box.Stamp)".ToLowerInvariant() -ceq $Previous.ToLowerInvariant()) {
                $null = Start-CreatedContainer -Want @{ $name = $box.Image }
            }
        }
    }
    # [TheHub #63047, review F2] The health wait may start a frontend left
    # created, but only on the image this resume vetted: the frontend as it
    # stands now, if it carries -Previous. Any other container (another sha,
    # or none) gets a value no image id equals, so it is never started.
    $front = Get-ContainerBox -Name 'mykronos-frontend'
    $vetted = $(if ($front.Exists -and $front.Image -and "$($front.Stamp)".ToLowerInvariant() -ceq $Previous.ToLowerInvariant()) { $front.Image } else { 'no-vetted-image' })
    $health = Wait-DeployHealthy -FrontendImage $vetted
    $after = @(foreach ($n in $script:DeployWatchContainers) { Get-ContainerBox -Name $n })
    foreach ($b in $after) {
        if ($b.State -ne 'running' -or "$($b.Stamp)".ToLowerInvariant() -cne $Previous.ToLowerInvariant()) {
            return (& $result $false "$($b.Name) is not running on $Previous after the resume")
        }
    }
    if (-not $health.Ok) { return (& $result $false "the containers did not become healthy ($($health.Detail))") }
    return (& $result $true "both containers run $Previous, healthy ($($health.Detail))")
}
