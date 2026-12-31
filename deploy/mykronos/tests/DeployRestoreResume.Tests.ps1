# TheHub #63047. Incident #37835: a fast deploy's switch-back put the
# backend back on the previous sha and left mykronos-frontend `created`, and
# the watcher's `deploy.ps1 -Restore` then refused: the backend no longer
# ran the failed deploy's sha. -Restore now RESUMES in exactly that case:
# the most recent deploy's signed ledger line says it replaced <prev>, -Tag
# is <prev>, the backend already runs <prev>, and every container is either
# on <prev> (running, created or exited) or absent. It starts the ones that
# are not running and recreates an absent one from a :latest that carries
# <prev>, pulls nothing, and logs kind=restore_resume. Any other mix
# refuses before anything moves (`restore_refused`), as before.
#
# deploy.ps1 runs here whole, in a child pwsh, over a FAKE host:
#   - `docker` is a FUNCTION in the child's global scope, so it shadows any
#     docker binary on PATH: nothing here can reach a Docker daemon. It
#     keeps the state a host would (each container's state, health and image
#     id; what each :latest points at; each image's stamp) and logs every
#     call;
#   - Start-Sleep, Invoke-RestMethod, Invoke-WebRequest and git are shadowed
#     the same way (no wait, no network, no repository);
#   - the deploy lock is a TestDrive directory (MYKRONOS_DEPLOY_LOCK_DIR);
#   - [TheHub #62970] a full restore reads the publish record of the sha it
#     restores: the tree's ConcourseRead.ps1 is PublishedConcourse.ps1, where
#     every commit was published, never the real reader.
# Run from the repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests/DeployRestoreResume.Tests.ps1"

BeforeAll {
    $script:Pwsh = (Get-Process -Id $PID).Path
    $script:New = 'fcdfff150ad0ad8dd16d43be60b70a04982fab3c'
    $script:Prev = '11c9b4a4' + ('b' * 32)
    $script:Third = '5' * 40
    $script:PrevBack = 'sha256:' + ('1' * 64)
    $script:PrevFront = 'sha256:' + ('2' * 64)
    $script:NewBack = 'sha256:' + ('b' * 64)
    $script:NewFront = 'sha256:' + ('f' * 64)
    $script:ThirdBack = 'sha256:' + ('5' * 64)
    $script:ThirdFront = 'sha256:' + ('6' * 64)
    $script:Token = 'fixture-token'

    $script:Base = Join-Path $TestDrive 'rr63047'
    $mk = Join-Path $script:Base 'tree/deploy/mykronos'
    New-Item -ItemType Directory -Path $mk -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $script:Base 'tree/backend') -Force | Out-Null
    foreach ($f in @('deploy.ps1', 'DeployLock.ps1', 'DeployWatch.ps1', 'DeployVerdict.ps1', 'StackDeployClient.ps1')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot "../$f") -Destination (Join-Path $mk $f)
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'PublishedConcourse.ps1') -Destination (Join-Path $mk 'ConcourseRead.ps1')
    # [TheHub #63474] The operator's settings, and a TestDrive file for them:
    # never the operator's real endpoints.psd1.
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../../OperatorEndpoint.ps1') -Destination (Join-Path $script:Base 'tree/deploy/OperatorEndpoint.ps1')
    $script:OperatorConfig = Join-Path $script:Base 'endpoints.psd1'
    Set-Content -LiteralPath (Join-Path $script:Base 'tree/backend/.env') -Encoding ascii `
        -Value "MYKRONOS_VIEWER_TOKEN=$($script:Token)"
    $script:Deploy = Join-Path $mk 'deploy.ps1'
    $script:Ledger = Join-Path $mk 'deploy-risk-log.jsonl'

    # The fake host. Dot-free: it defines global functions, then runs
    # deploy.ps1 with the arguments the world names.
    $script:FakeHost = Join-Path $script:Base 'fake-host.ps1'
    Set-Content -LiteralPath $script:FakeHost -Encoding ascii -Value @'
param([string]$WorldPath, [string]$OutDir)
$global:World = Get-Content -Raw -LiteralPath $WorldPath | ConvertFrom-Json -AsHashtable
$global:CallsFile = Join-Path $OutDir 'docker-calls.log'
$env:MYKRONOS_DEPLOY_LOCK_DIR = $global:World.lockDir
$env:MYKRONOS_DEPLOY_LOCK_TOKEN = $null
$env:MYKRONOS_OPERATOR_CONFIG = $global:World.operatorConfig
function global:Start-Sleep { }
function global:Invoke-RestMethod { throw 'fake host: no network' }
function global:Invoke-WebRequest { throw 'fake host: no network' }
function global:git { $global:LASTEXITCODE = 1 }
function global:docker {
    $a = $args -join ' '
    Add-Content -LiteralPath $global:CallsFile -Value $a
    $global:LASTEXITCODE = 0
    $W = $global:World
    if ($a -match '^inspect -f (.+) (mykronos-\w+)$') {
        $fmt = $Matches[1]
        $c = $W.containers[$Matches[2]]
        if (-not $c) { $global:LASTEXITCODE = 1; return }
        $health = $(if ($c.state -eq 'running') { $c.health } else { $null })
        if ($fmt -like '*State.Status*Image*') {
            return "$($c.state)|$(if ($health) { $health } else { 'none' })|$($c.image)"
        }
        if ($fmt -like '*Health.Status*') {
            if (-not $health) { $global:LASTEXITCODE = 1; return }
            return $health
        }
        if ($fmt -like '*State.Status*') { return $c.state }
        if ($fmt -eq '{{.Image}}') { return $c.image }
        if ($fmt -like '*Config.Env*') { return @('PATH=/usr/bin', "MYKRONOS_BUILD_SHA=$($W.stampOf[$c.image])") }
        $global:LASTEXITCODE = 1; return
    }
    if ($a -match '^image inspect -f .*Config\.Env.* (mykronos-\w+):latest$') {
        $id = $W.latest[$Matches[1]]
        if (-not $id) { $global:LASTEXITCODE = 1; return }
        return @('PATH=/usr/bin', "MYKRONOS_BUILD_SHA=$($W.stampOf[$id])")
    }
    if ($a -eq 'exec mykronos-backend printenv MYKRONOS_BUILD_SHA') {
        $c = $W.containers['mykronos-backend']
        if (-not $c -or $c.state -ne 'running') { $global:LASTEXITCODE = 1; return }
        return $W.stampOf[$c.image]
    }
    if ($a -like 'exec *') { return 'briefing' }
    if ($a -match '^start (mykronos-\w+)$') {
        $c = $W.containers[$Matches[1]]
        if (-not $c -or $W.startFails) { $global:LASTEXITCODE = 1; return }
        $c.state = 'running'; $c.health = 'healthy'
        return $Matches[1]
    }
    if ($a -match '^tag (\S+) (mykronos-\w+):latest$') { $W.latest[$Matches[2]] = $Matches[1]; return }
    if ($a -like 'compose *up -d*') {
        $services = @([regex]::Matches($a, '\b(backend|frontend)\b') | ForEach-Object { "mykronos-$($_.Value)" })
        if ($services.Count -eq 0) { $services = @('mykronos-backend', 'mykronos-frontend') }
        foreach ($n in $services) {
            $state = $(if (@($W.composeLeavesCreated) -contains $n) { 'created' } else { 'running' })
            $image = $(if ($W.composeImage -and $W.composeImage[$n]) { $W.composeImage[$n] } else { $W.latest[$n] })
            $W.containers[$n] = @{ state = $state; health = 'healthy'; image = $image }
            if ($state -eq 'created') { $global:LASTEXITCODE = 1 }
        }
        return
    }
    # A pull, or anything this host does not model, fails: nothing here pulls.
    $global:LASTEXITCODE = 1
}
$code = 0
try {
    $deployArgs = $global:World.args
    & $global:World.deploy @deployArgs *>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { $code = $LASTEXITCODE }
} catch {
    "THROWN: $($_.Exception.Message)"
    $code = 3
} finally {
    $global:World | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutDir 'world-after.json') -Encoding ascii
}
exit $code
'@

    function Get-Mac {
        param([string]$Text)
        $h = [System.Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($script:Token))
        try { return ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').ToLowerInvariant() }
        finally { $h.Dispose() }
    }

    function Write-FailedFastDeployLedger {
        # What deploy.ps1 -Fast wrote before it pulled NEW over PREV, then
        # what its failed switch-back wrote (incident #37835).
        $nonce = [guid]::NewGuid().ToString('N')
        $lines = @(
            (@{ event = 'deploying'; tag = $script:New; previous = $script:Prev; nonce = $nonce
                    mac = (Get-Mac "deploying|$($script:New)|$($script:Prev)|$nonce"); path = 'fast'
                    switch_back_backend = $script:PrevBack; switch_back_frontend = $script:PrevFront } | ConvertTo-Json -Compress),
            (@{ event = 'switch_back'; tag = $script:New; path = 'fast'; reason = 'smoke'; restored = $script:Prev; ok = $false
                    result = 'docker compose up failed on the switch-back' } | ConvertTo-Json -Compress)
        )
        Set-Content -LiteralPath $script:Ledger -Encoding ascii -Value $lines
    }

    function Invoke-Restore {
        # deploy.ps1 -Restore over the fake host. -Containers: name ->
        # @{ state; health; image } (a name left out is absent).
        param([hashtable]$Containers, [string]$Tag = $script:Prev, [hashtable]$Latest = $null,
            [string[]]$ComposeLeavesCreated = @(), [switch]$StartFails, [hashtable]$ComposeImage = @{}, [switch]$NoStart,
            # [TheHub #63474] The operator file's Registry (none when empty), and a run without -Registry.
            [string]$RegistrySetting = '', [switch]$NoRegistry)
        if (-not $Latest) {
            # After a switch-back, :latest is the previous images again.
            $Latest = @{ 'mykronos-backend' = $script:PrevBack; 'mykronos-frontend' = $script:PrevFront }
        }
        Write-FailedFastDeployLedger
        $out = Join-Path $script:Base ('run-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        $lockDir = Join-Path $script:Base 'deploy.lock'
        Remove-Item -LiteralPath $lockDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $script:OperatorConfig -Force -ErrorAction SilentlyContinue
        if ($RegistrySetting) {
            Set-Content -LiteralPath $script:OperatorConfig -Encoding ascii -Value "@{ Registry = '$RegistrySetting' }"
        }
        $world = @{
            deploy = $script:Deploy; lockDir = $lockDir; operatorConfig = $script:OperatorConfig
            args = @{ Tag = $Tag; Restore = $true; GateWaitMinutes = 0; Registry = 'localhost:5000' }
            containers = $Containers; latest = $Latest; composeLeavesCreated = $ComposeLeavesCreated
            startFails = [bool]$StartFails
            composeImage = $ComposeImage
            stampOf = @{ $script:PrevBack = $script:Prev; $script:PrevFront = $script:Prev
                $script:NewBack = $script:New; $script:NewFront = $script:New
                $script:ThirdBack = $script:Third; $script:ThirdFront = $script:Third }
        }
        if ($NoStart) { $world.args['NoStart'] = $true }
        if ($NoRegistry) { $world.args.Remove('Registry') }
        $worldPath = Join-Path $out 'world.json'
        $world | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $worldPath -Encoding ascii
        $log = Join-Path $out 'output.log'
        & $script:Pwsh -NoProfile -NonInteractive -File $script:FakeHost -WorldPath $worldPath -OutDir $out *> $log
        $code = $LASTEXITCODE
        $text = Get-Content -LiteralPath $log -Raw
        $calls = @(if (Test-Path -LiteralPath (Join-Path $out 'docker-calls.log')) { Get-Content -LiteralPath (Join-Path $out 'docker-calls.log') })
        $after = Get-Content -Raw -LiteralPath (Join-Path $out 'world-after.json') | ConvertFrom-Json -AsHashtable
        $ledger = @(Get-Content -LiteralPath $script:Ledger | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
        $kind = $null
        if ($text -match 'DEPLOY-PRE-MOVE-REFUSAL kind=([a-z_]+)') { $kind = $Matches[1] }
        return [pscustomobject]@{ Code = $code; Text = $text; Kind = $kind; Calls = $calls; After = $after; Ledger = $ledger
            Moved = @($calls | Where-Object { $_ -match '^(pull|tag|compose|start|stop|rm|restart|run) ' }) }
    }

    function Box {
        param([string]$State, [string]$Image, [string]$Health = 'healthy')
        return @{ state = $State; health = $Health; image = $Image }
    }
}

Describe 'deploy.ps1 -Restore resumes a switch-back that left a container unstarted (TheHub #63047, AC2)' {

    It 'starts the frontend left created on the previous sha, pulls nothing, and logs kind=restore_resume' {
        $r = Invoke-Restore -Containers @{
            'mykronos-backend'  = (Box running $script:PrevBack)
            'mykronos-frontend' = (Box created $script:PrevFront)
        }
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Kind | Should -BeNullOrEmpty
        $r.Text | Should -Match 'kind=restore_resume'
        ($r.Moved -join ', ') | Should -Be 'start mykronos-frontend'
        $r.After.containers['mykronos-frontend'].state | Should -Be 'running'
        $r.After.containers['mykronos-frontend'].image | Should -Be $script:PrevFront
        $r.After.containers['mykronos-backend'].image | Should -Be $script:PrevBack
        $restore = @($r.Ledger | Where-Object { $_.event -eq 'restore' })
        $restore.Count | Should -Be 1
        $restore[0].kind | Should -Be 'restore_resume'
        $restore[0].restores | Should -Be $script:Prev
        $restore[0].failed_deploy | Should -Be $script:New
        (@($restore[0].start) -join ', ') | Should -Be 'mykronos-frontend'
        $done = @($r.Ledger | Where-Object { $_.event -eq 'resumed' })
        $done.Count | Should -Be 1
        $done[0].kind | Should -Be 'restore_resume'
        $done[0].ok | Should -BeTrue
    }

    It 'recreates an absent frontend from a :latest that carries the previous sha, and only that service' {
        $r = Invoke-Restore -Containers @{ 'mykronos-backend' = (Box running $script:PrevBack) }
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Text | Should -Match 'kind=restore_resume'
        @($r.Moved | Where-Object { $_ -like 'compose *' }) | Should -HaveCount 1
        @($r.Moved | Where-Object { $_ -like 'compose *' })[0] | Should -Match 'up -d --no-deps frontend$'
        @($r.Moved | Where-Object { $_ -match '^(pull|tag) ' }) | Should -BeNullOrEmpty
        $r.After.containers['mykronos-frontend'].state | Should -Be 'running'
        $r.After.containers['mykronos-frontend'].image | Should -Be $script:PrevFront
    }

    It 'starts a recreated frontend that compose again left created' {
        $r = Invoke-Restore -Containers @{ 'mykronos-backend' = (Box running $script:PrevBack) } `
            -ComposeLeavesCreated @('mykronos-frontend')
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Calls | Should -Contain 'start mykronos-frontend'
        $r.After.containers['mykronos-frontend'].state | Should -Be 'running'
    }

    It 'fails, and names the container and its state, when the start does not take' {
        $r = Invoke-Restore -StartFails -Containers @{
            'mykronos-backend'  = (Box running $script:PrevBack)
            'mykronos-frontend' = (Box created $script:PrevFront)
        }
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -BeNullOrEmpty
        $r.Text | Should -Match 'mykronos-frontend created'
        $done = @($r.Ledger | Where-Object { $_.event -eq 'resumed' })
        $done.Count | Should -Be 1
        $done[0].ok | Should -BeFalse
    }

    It 'a refusal on the resume path names the container that blocks it, and the sha it is on' {
        $forward = Invoke-Restore -Containers @{
            'mykronos-backend'  = (Box running $script:PrevBack)
            'mykronos-frontend' = (Box created $script:NewFront)
        }
        $forward.Kind | Should -Be 'restore_refused'
        $forward.Text | Should -Match "mykronos-frontend is created on $($script:New.Substring(0, 12))"
        $absent = Invoke-Restore -Containers @{ 'mykronos-backend' = (Box running $script:PrevBack) } `
            -Latest @{ 'mykronos-backend' = $script:PrevBack; 'mykronos-frontend' = $script:NewFront }
        $absent.Kind | Should -Be 'restore_refused'
        $absent.Text | Should -Match 'mykronos-frontend:latest'
        @($absent.Ledger | Where-Object { $_.event -eq 'refused' })[-1].kind | Should -Be 'restore_refused'
    }

    It 'F2: a frontend recreated on another sha than the vetted :latest is never started by the health wait' {
        # The :latest the plan vetted carries the previous sha; by the time
        # compose recreates the container, it resolves to another image (a
        # retag under the lock). It is left created, and nothing may start it.
        $r = Invoke-Restore -Containers @{ 'mykronos-backend' = (Box running $script:PrevBack) } `
            -ComposeLeavesCreated @('mykronos-frontend') -ComposeImage @{ 'mykronos-frontend' = $script:NewFront }
        $r.Code | Should -Not -Be 0
        $r.Calls | Should -Not -Contain 'start mykronos-frontend'
        $r.After.containers['mykronos-frontend'].state | Should -Be 'created'
        $r.After.containers['mykronos-frontend'].image | Should -Be $script:NewFront
        @($r.Ledger | Where-Object { $_.event -eq 'resumed' })[0].ok | Should -BeFalse
    }

    It 'F3: -Restore -NoStart on a resume refuses before anything is written or moved' {
        $r = Invoke-Restore -NoStart -Containers @{
            'mykronos-backend'  = (Box running $script:PrevBack)
            'mykronos-frontend' = (Box created $script:PrevFront)
        }
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -Be 'usage'
        $r.Text | Should -Match '-NoStart'
        $r.Moved | Should -BeNullOrEmpty
        @($r.Ledger | Where-Object { $_.event -in @('restore', 'resumed') }) | Should -BeNullOrEmpty
        $r.After.containers['mykronos-frontend'].state | Should -Be 'created'
    }

    It 'N2: the -NoStart refusal says the backend carries the sha, never that it runs it (it may be created)' {
        $r = Invoke-Restore -NoStart -Containers @{
            'mykronos-backend'  = (Box created $script:PrevBack)
            'mykronos-frontend' = (Box created $script:PrevFront)
        }
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -Be 'usage'
        $r.Text | Should -Match 'the backend carries'
        $r.Text | Should -Not -Match 'already runs'
        $r.After.containers['mykronos-backend'].state | Should -Be 'created'
    }

    It 'F4: a backend that is itself created is not said to be running; the resume starts both' {
        $r = Invoke-Restore -Containers @{
            'mykronos-backend'  = (Box created $script:PrevBack)
            'mykronos-frontend' = (Box created $script:PrevFront)
        }
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Text | Should -Not -Match 'the backend already runs'
        $r.Text | Should -Match 'the backend carries it'
        $r.Calls | Should -Contain 'start mykronos-backend'
        $r.Calls | Should -Contain 'start mykronos-frontend'
    }
}

Describe 'deploy.ps1 -Restore still refuses everything that is not a resume (TheHub #63047, guards)' {

    It 'refuses when the backend runs a third sha, neither the failed deploy nor the one it replaced' {
        $r = Invoke-Restore -Containers @{
            'mykronos-backend'  = (Box running $script:ThirdBack)
            'mykronos-frontend' = (Box running $script:ThirdFront)
        }
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -Be 'restore_refused'
        $r.Text | Should -Match 'the most recent recorded deploy'
        $r.Moved | Should -BeNullOrEmpty
        $r.Text | Should -Not -Match 'kind=restore_resume'
    }

    It 'refuses a -Tag other than the recorded previous sha while the backend runs that sha' {
        $r = Invoke-Restore -Tag $script:Third -Containers @{
            'mykronos-backend'  = (Box running $script:PrevBack)
            'mykronos-frontend' = (Box created $script:PrevFront)
        }
        $r.Kind | Should -Be 'restore_refused'
        $r.Moved | Should -BeNullOrEmpty
    }

    It 'never moves forward: refuses a frontend left created on the failed deploy''s sha' {
        $r = Invoke-Restore -Containers @{
            'mykronos-backend'  = (Box running $script:PrevBack)
            'mykronos-frontend' = (Box created $script:NewFront)
        }
        $r.Kind | Should -Be 'restore_refused'
        $r.Moved | Should -BeNullOrEmpty
    }

    It 'never touches a third sha: refuses a frontend running one' {
        $r = Invoke-Restore -Containers @{
            'mykronos-backend'  = (Box running $script:PrevBack)
            'mykronos-frontend' = (Box running $script:ThirdFront)
        }
        $r.Kind | Should -Be 'restore_refused'
        $r.Moved | Should -BeNullOrEmpty
    }

    It 'refuses to recreate an absent frontend from a :latest that carries another sha' {
        $r = Invoke-Restore -Containers @{ 'mykronos-backend' = (Box running $script:PrevBack) } `
            -Latest @{ 'mykronos-backend' = $script:PrevBack; 'mykronos-frontend' = $script:NewFront }
        $r.Kind | Should -Be 'restore_refused'
        $r.Moved | Should -BeNullOrEmpty
    }

    It 'refuses when both containers already run the previous sha: there is nothing to resume' {
        $r = Invoke-Restore -Containers @{
            'mykronos-backend'  = (Box running $script:PrevBack)
            'mykronos-frontend' = (Box running $script:PrevFront)
        }
        $r.Kind | Should -Be 'restore_refused'
        $r.Moved | Should -BeNullOrEmpty
    }

    It 'a backend still on the failed sha takes the full restore, as before: it pulls (and the fake pull fails)' {
        $r = Invoke-Restore -Containers @{
            'mykronos-backend'  = (Box running $script:NewBack 'unhealthy')
            'mykronos-frontend' = (Box running $script:NewFront)
        }
        $r.Text | Should -Match 'Pulling images'
        # [TheHub #62970] By the digest the previous sha's publish job recorded, never its tag.
        @($r.Calls | Where-Object { $_ -match '^pull ' }) | Should -Be @("pull localhost:5000/mykronos-backend@sha256:$('b' * 64)")
        $r.Kind | Should -Be 'pull_failed'
        $r.Text | Should -Not -Match 'kind=restore_resume'
        @($r.Ledger | Where-Object { $_.event -eq 'restore' })[0].PSObject.Properties.Name | Should -Not -Contain 'kind'
    }

    # [TheHub #63474] G9b: after runbook step 2 the images are in another
    # host's registry. -Restore (the watcher's way back) takes it from the
    # operator's one Registry setting, as -Fast does.
    It 'without -Registry the full restore pulls by digest from the operator''s Registry setting' {
        $r = Invoke-Restore -NoRegistry -RegistrySetting 'registry.example.test' -Containers @{
            'mykronos-backend'  = (Box running $script:NewBack 'unhealthy')
            'mykronos-frontend' = (Box running $script:NewFront)
        }
        @($r.Calls | Where-Object { $_ -match '^pull ' }) | Should -Be @("pull registry.example.test/mykronos-backend@sha256:$('b' * 64)")
        $r.Kind | Should -Be 'pull_failed'
    }

    It 'without -Registry and with no setting it pulls from today''s localhost:5000, as before' {
        $r = Invoke-Restore -NoRegistry -Containers @{
            'mykronos-backend'  = (Box running $script:NewBack 'unhealthy')
            'mykronos-frontend' = (Box running $script:NewFront)
        }
        @($r.Calls | Where-Object { $_ -match '^pull ' }) | Should -Be @("pull localhost:5000/mykronos-backend@sha256:$('b' * 64)")
    }

    It '-Registry still wins for one run over the setting' {
        $r = Invoke-Restore -RegistrySetting 'registry.example.test' -Containers @{
            'mykronos-backend'  = (Box running $script:NewBack 'unhealthy')
            'mykronos-frontend' = (Box running $script:NewFront)
        }
        @($r.Calls | Where-Object { $_ -match '^pull ' }) | Should -Be @("pull localhost:5000/mykronos-backend@sha256:$('b' * 64)")
    }

    It 'an unfit Registry setting refuses before anything moves, its value unprinted' {
        $r = Invoke-Restore -NoRegistry -RegistrySetting 'https://s3cret.example.test' -Containers @{
            'mykronos-backend'  = (Box running $script:NewBack 'unhealthy')
            'mykronos-frontend' = (Box running $script:NewFront)
        }
        $r.Kind | Should -Be 'registry_setting'
        $r.Moved | Should -BeNullOrEmpty
        $r.Text | Should -Not -Match 's3cret'
    }
}

Describe 'the way back is described as it now works (TheHub #63047, D2 and D3)' {

    BeforeAll {
        $script:DeployText = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../deploy.ps1') -Raw
        $script:WatchText = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../Watch-AutoDeploy.ps1') -Raw
        # The F1 guard: does this line dump a container's whole environment?
        $script:DumpsEnv = {
            param([string]$Line)
            if ($Line -match 'docker (container |compose )?exec .*\b(env|printenv)\s*(\||$|`)') { return $true }
            if ($Line -match '/proc/[^\s/]+/environ') { return $true }
            if ($Line -match '(?i)\b(Get-ChildItem|gci|dir|ls)\s+(-Path\s+)?env:\s*(\||$|`)') { return $true }
            if ($Line -match 'docker (container )?inspect\b') {
                # Config.Env is fine only when nothing but the one name is kept.
                if ($Line -match 'Config\.Env' -and $Line -notmatch "Select-String '\^MYKRONOS_BUILD_SHA='" -and
                    $Line -notmatch '\$\w+\s*=') { return $true }
                # A whole inspect: the container name straight after, no -f / --format.
                if ($Line -match 'docker (container )?inspect\s+[\w.-]+`?[.,;)]*\s*(\||$)') { return $true }
            }
            return $false
        }
    }

    It 'D2: the fast path keeps the frontend''s own pre-swap stamp and confirms the switch-back by it' {
        $script:DeployText | Should -Match '\$previousFrontendSha = Get-ContainerStamp -Name "mykronos-frontend"'
        $script:DeployText | Should -Match '-PreviousFrontendSha \$previousFrontendSha'
    }

    It 'D3: a failed switch-back says what -Restore will do: resume on the previous sha, nothing else' {
        $script:DeployText | Should -Match 'SWITCH-BACK FAILED'
        $script:DeployText | Should -Match 'resumes'
    }

    It 'AC4: the runbook has the resume path and lists restore_resume among the rollback kinds' {
        $runbook = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../../docs/OPERATOR-TASKS.md') -Raw
        $runbook | Should -Match '### Switch-back left a container unstarted'
        $runbook | Should -Match '\| `restore_resume` \|'
        $runbook | Should -Match '-Registry localhost:5000 -Restore -GateWaitMinutes 0'
        $script:DeployText | Should -Match 'kind = "restore_resume"'
    }

    It 'F1: the runbook reads the frontend sha with the filtered inspect, for every container state' {
        $runbook = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../../docs/OPERATOR-TASKS.md') -Raw
        $runbook | Should -Match ([regex]::Escape("docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' mykronos-frontend | Select-String '^MYKRONOS_BUILD_SHA='"))
        # The frontend image is distroless: no printenv and no shell, so docker exec cannot read it.
        $runbook | Should -Not -Match 'docker exec mykronos-frontend'
        # .Config.Env is the CONTAINER's config (which is why the tokens are in it), not the image's.
        $runbook | Should -Not -Match 'image config'
        $runbook | Should -Match "container's config"
    }

    It 'F1: no runbook or deploy script prints a whole container environment' {
        $root = Join-Path $PSScriptRoot '../../..'
        $files = @(Get-ChildItem -LiteralPath (Join-Path $root 'docs') -Recurse -Filter *.md) +
            @(Get-ChildItem -LiteralPath (Join-Path $root 'deploy') -Recurse -Include *.ps1, *.sh, *.md -File |
                Where-Object { $_.FullName -notmatch '[\\/]tests[\\/]' })
        $bad = foreach ($f in $files) {
            foreach ($line in (Get-Content -LiteralPath $f.FullName)) {
                if (& $script:DumpsEnv $line) { "$($f.Name): $($line.Trim())" }
            }
        }
        @($bad) | Should -BeNullOrEmpty -Because ($bad -join "`n")
    }

    It 'N1: the guard flags <Line>' -ForEach @(
        @{ Line = 'docker inspect mykronos-frontend' }
        @{ Line = 'docker container inspect mykronos-frontend' }
        @{ Line = '`docker inspect mykronos-frontend`' }
        @{ Line = 'docker inspect mykronos-frontend | ConvertFrom-Json' }
        @{ Line = 'docker container inspect -f "{{.Config.Env}}" mykronos-frontend' }
        @{ Line = 'docker inspect -f "{{json .Config.Env}}" mykronos-frontend | Select-String TOKEN' }
        @{ Line = 'docker exec mykronos-frontend env' }
        @{ Line = 'docker container exec mykronos-frontend env' }
        @{ Line = 'docker container exec -it mykronos-backend printenv' }
        @{ Line = 'docker compose exec frontend env' }
        @{ Line = 'Get-ChildItem env:' }
        @{ Line = 'gci env: | Format-Table' }
        @{ Line = 'docker exec mykronos-backend cat /proc/1/environ' }
    ) {
        (& $script:DumpsEnv $Line) | Should -BeTrue
    }

    It 'N1: the guard leaves <Line> alone' -ForEach @(
        @{ Line = "docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' mykronos-frontend | Select-String '^MYKRONOS_BUILD_SHA='" }
        @{ Line = 'docker exec mykronos-backend printenv MYKRONOS_BUILD_SHA' }
        @{ Line = "docker inspect -f '{{.State.Status}}' mykronos-frontend" }
        @{ Line = "docker inspect mykronos-backend --format '{{range .Mounts}}{{.Source}}{{end}}'" }
        @{ Line = 'it reads the stamp from `docker inspect mykronos-backend`, the image ENV the backend serves' }
        @{ Line = '$raw = & docker inspect $container 2>&1' }
    ) {
        (& $script:DumpsEnv $Line) | Should -BeFalse
    }

    It 'D3: the -NoFast help no longer says the -Restore rollback simply still runs' {
        $script:WatchText | Should -Not -Match 'the -Restore rollback below still runs'
        $script:WatchText | Should -Match 'restore_resume'
    }
}
