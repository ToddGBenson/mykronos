# TheHub #62904. deploy.ps1 refuses a -Tag that production already contains
# (an ancestor of the running MYKRONOS_BUILD_SHA, and not that sha) unless
# -AllowDowngrade is given. -Restore, the ledger-bound rollback, is not
# asked: it is a downgrade by design and already ships only the one sha the
# last deploy replaced.
#
# deploy.ps1 runs here as a child pwsh, exactly as the watcher and Start-Here
# run it, inside a throwaway tree:
#   - git is REAL, over two throwaway repositories in TestDrive (an "origin"
#     and the deploy checkout cloned from it), so the ancestor answer is git's
#     own and the fetch path is exercised without a network;
#   - docker is a STUB (docker.ps1 first on PATH): `docker inspect` and
#     `docker exec mykronos-backend printenv MYKRONOS_BUILD_SHA` answer the
#     running sha the test chose, and every call is logged;
#   - backend/.env carries no token, so the ratchet is never asked over the
#     network: a run that gets past the downgrade check stops at
#     `risk_unasked` before anything is pulled.
# Run from the repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests/DeployDowngrade.Tests.ps1"

BeforeAll {
    $script:Pwsh = (Get-Process -Id $PID).Path
    $script:Base = Join-Path $TestDrive 'dg62904'
    $origin = Join-Path $script:Base 'origin'
    $script:Tree = Join-Path $script:Base 'tree'
    New-Item -ItemType Directory -Path $origin -Force | Out-Null

    function Invoke-FixtureGit {
        param([string]$Dir, [string[]]$GitArgs)
        $out = & git -C $Dir -c user.name=fixture -c user.email=fixture@example.invalid @GitArgs 2>&1
        if ($LASTEXITCODE -ne 0) { throw "fixture git $($GitArgs -join ' ') failed: $out" }
        return $out
    }
    Invoke-FixtureGit $origin @('init', '-q', '-b', 'main') | Out-Null
    $script:C = @()
    foreach ($n in 1..3) {
        Invoke-FixtureGit $origin @('commit', '-q', '--allow-empty', '-m', "c$n") | Out-Null
        $script:C += "$(Invoke-FixtureGit $origin @('rev-parse', 'HEAD'))".Trim()
    }
    & git clone -q $origin $script:Tree 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'fixture clone failed' }
    # A commit the deploy checkout has not fetched yet: production may run a
    # main newer than the checkout it is deployed from.
    Invoke-FixtureGit $origin @('commit', '-q', '--allow-empty', '-m', 'c4') | Out-Null
    $script:C4 = "$(Invoke-FixtureGit $origin @('rev-parse', 'HEAD'))".Trim()

    $deployDir = Join-Path $script:Tree 'deploy\mykronos'
    New-Item -ItemType Directory -Path $deployDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\deploy.ps1') -Destination (Join-Path $deployDir 'deploy.ps1')
    $script:Deploy = Join-Path $deployDir 'deploy.ps1'
    $script:Ledger = Join-Path $deployDir 'deploy-risk-log.jsonl'
    New-Item -ItemType Directory -Path (Join-Path $script:Tree 'backend') -Force | Out-Null
    # No MYKRONOS_ADMIN_TOKEN or MYKRONOS_VIEWER_TOKEN: the ratchet is never asked.
    Set-Content -LiteralPath (Join-Path $script:Tree 'backend\.env') -Value 'MYKRONOS_FIXTURE=1' -Encoding ascii

    $script:StubDir = Join-Path $script:Base 'stub'
    New-Item -ItemType Directory -Path $script:StubDir -Force | Out-Null
    $script:DockerLog = Join-Path $script:Base 'docker-calls.log'
    Set-Content -LiteralPath (Join-Path $script:StubDir 'docker.ps1') -Encoding ascii -Value @'
Add-Content -LiteralPath $env:STUB_DOCKER_LOG -Value ($args -join ' ')
$running = $env:STUB_RUNNING
if ($args[0] -eq 'inspect') {
    if (-not $running) { exit 1 }
    Write-Output "MYKRONOS_BUILD_SHA=$running"
    exit 0
}
if ($args[0] -eq 'exec' -and $args[1] -eq 'mykronos-backend' -and $args[2] -eq 'printenv' -and $args[3] -eq 'MYKRONOS_BUILD_SHA' -and $args.Count -eq 4) {
    if (-not $running -or $env:STUB_EXEC_FAILS) { exit 1 }
    Write-Output $running
    exit 0
}
exit 1
'@

    function Invoke-Deploy {
        # deploy.ps1 in a child pwsh; returns its exit code, output and the
        # pre-move refusal kind it printed (or $null).
        param([string]$Running, [string[]]$DeployArgs, [switch]$ExecFails)
        Remove-Item -LiteralPath $script:DockerLog, $script:Ledger -Force -ErrorAction SilentlyContinue
        $log = Join-Path $script:Base ("run-" + [guid]::NewGuid().ToString('N') + '.log')
        $saved = @{ PATH = $env:PATH; R = $env:STUB_RUNNING; L = $env:STUB_DOCKER_LOG; E = $env:STUB_EXEC_FAILS }
        try {
            $env:PATH = "$script:StubDir;$env:PATH"
            $env:STUB_RUNNING = $Running
            $env:STUB_DOCKER_LOG = $script:DockerLog
            $env:STUB_EXEC_FAILS = $(if ($ExecFails) { '1' } else { '' })
            & $script:Pwsh -NoProfile -NonInteractive -File $script:Deploy @DeployArgs *> $log
            $code = $LASTEXITCODE
        } finally {
            $env:PATH = $saved.PATH; $env:STUB_RUNNING = $saved.R; $env:STUB_DOCKER_LOG = $saved.L; $env:STUB_EXEC_FAILS = $saved.E
        }
        $text = (Get-Content -LiteralPath $log -Raw)
        $kind = $null
        if ($text -match 'DEPLOY-PRE-MOVE-REFUSAL kind=([a-z_]+)') { $kind = $Matches[1] }
        $calls = @(if (Test-Path -LiteralPath $script:DockerLog) { Get-Content -LiteralPath $script:DockerLog })
        $ledger = @(if (Test-Path -LiteralPath $script:Ledger) { Get-Content -LiteralPath $script:Ledger | ForEach-Object { $_ | ConvertFrom-Json } })
        return [pscustomobject]@{ Code = $code; Text = $text; Kind = $kind; DockerCalls = $calls; Ledger = $ledger }
    }
}

AfterAll {
    # git writes its objects read-only, which TestDrive's own cleanup cannot delete.
    Remove-Item -LiteralPath $script:Base -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'deploy.ps1 refuses a downgrade unless -AllowDowngrade (TheHub #62904)' {

    It 'refuses a -Tag that is an ancestor of the running sha, before anything moves' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[0], '-GateWaitMinutes', '0')
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -Be 'downgrade_refused'
        $r.Text | Should -Match ('production already contains ' + $script:C[0].Substring(0, 12))
        $r.Text | Should -Match '-AllowDowngrade'
        $r.Text | Should -Match 'Nothing has been pulled'
    }
    It 'records the refusal in the ledger with both shas' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[0], '-GateWaitMinutes', '0')
        $line = @($r.Ledger | Where-Object { $_.event -eq 'refused' -and $_.kind -eq 'downgrade_refused' })
        $line.Count | Should -Be 1
        $line[0].tag | Should -Be $script:C[0]
        $line[0].deployed | Should -Be $script:C[2]
    }
    It 'refuses a short -Tag of an ancestor too' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[1].Substring(0, 12), '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'downgrade_refused'
    }
    It 'refuses with -Fast as well, before the stored verdict is read' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[0], '-Fast')
        $r.Kind | Should -Be 'downgrade_refused'
    }
    It 'fetches once when the running sha is not in the checkout yet, then refuses' {
        $r = Invoke-Deploy -Running $script:C4 -DeployArgs @('-Tag', $script:C[1], '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'downgrade_refused'
    }
    It 'fails closed when it cannot place the -Tag against the running sha' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', ('d' * 40), '-GateWaitMinutes', '0')
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -Be 'downgrade_unverified'
        $r.Text | Should -Match '-AllowDowngrade'
    }
    It '-AllowDowngrade lets the older sha past this check to the ratchet, and says so' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[0], '-GateWaitMinutes', '0', '-AllowDowngrade')
        $r.Kind | Should -Be 'risk_unasked'
        $r.Text | Should -Match 'DOWNGRADE ALLOWED'
        @($r.Ledger | Where-Object { $_.event -eq 'downgrade_allowed' }).Count | Should -Be 1
    }
    It 'reads the running sha with printenv of the one variable, never the whole environment' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[0], '-GateWaitMinutes', '0')
        $exec = @($r.DockerCalls | Where-Object { $_ -match '^exec ' })
        $exec.Count | Should -BeGreaterThan 0
        foreach ($c in $exec) { $c | Should -Be 'exec mykronos-backend printenv MYKRONOS_BUILD_SHA' }
    }
}

Describe 'deploy.ps1 does not refuse what is not a downgrade (TheHub #62904)' {

    It 'a forward deploy goes on to the ratchet' {
        $r = Invoke-Deploy -Running $script:C[0] -DeployArgs @('-Tag', $script:C[2], '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'risk_unasked'
        $r.Text | Should -Not -Match 'DOWNGRADE'
    }
    It 'the running sha itself is not a downgrade' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[2], '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'risk_unasked'
        $r.Text | Should -Not -Match 'DOWNGRADE'
    }
    It 'with no running backend to read, there is nothing to downgrade from: it says so and goes on' {
        $r = Invoke-Deploy -Running $script:C[2] -ExecFails -DeployArgs @('-Tag', $script:C[0], '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'risk_unasked'
        $r.Text | Should -Match 'downgrade check skipped'
    }
    It '-Restore (the ledger-bound rollback) is not asked: it reaches its own ledger check' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[0], '-Restore', '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'restore_refused'
        $r.Text | Should -Not -Match 'DOWNGRADE'
    }
}
