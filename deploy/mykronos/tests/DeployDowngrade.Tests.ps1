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
#     `risk_unasked` before anything is pulled;
#   - [TheHub #62920] a run with -Force goes past the ratchet, takes the deploy
#     lock (a TestDrive directory via MYKRONOS_DEPLOY_LOCK_DIR, never the
#     host's) and meets the second check; one that passes it stops at the
#     stub's failed `docker pull` (`pull_failed`), so nothing is ever pulled;
#   - [TheHub #62970] before that pull it reads the publish record: the tree's
#     ConcourseRead.ps1 is PublishedConcourse.ps1, where every commit was
#     published, never the real reader.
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

    # [TheHub #62920] A commit on a line of its own, off c1: neither it nor c3
    # contains the other (diverged). Made with commit-tree and kept by a ref,
    # so the deploy checkout's working tree is never switched.
    $c1Tree = "$(Invoke-FixtureGit $script:Tree @('rev-parse', "$($script:C[0])^{tree}"))".Trim()
    $script:Side = "$(Invoke-FixtureGit $script:Tree @('commit-tree', $c1Tree, '-p', $script:C[0], '-m', 'side'))".Trim()
    Invoke-FixtureGit $script:Tree @('update-ref', 'refs/heads/side', $script:Side) | Out-Null

    $deployDir = Join-Path $script:Tree 'deploy\mykronos'
    New-Item -ItemType Directory -Path $deployDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\deploy.ps1') -Destination (Join-Path $deployDir 'deploy.ps1')
    # [TheHub #62920] A run that gets past the ratchet (-Force) takes the deploy
    # lock, so the lock helper travels with the script. The lock directory is
    # always a TestDrive one (MYKRONOS_DEPLOY_LOCK_DIR), never the host's.
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\DeployLock.ps1') -Destination (Join-Path $deployDir 'DeployLock.ps1')
    # [TheHub #62970] The publish record the pull is bound to, from a stand-in.
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\DeployVerdict.ps1') -Destination (Join-Path $deployDir 'DeployVerdict.ps1')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'PublishedConcourse.ps1') -Destination (Join-Path $deployDir 'ConcourseRead.ps1')
    # [TheHub #63477] The deploy target's reader. It and the registry setting
    # ([TheHub #63474]) read a TestDrive operator file, never the real one; it
    # does not exist, so the target is local.
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\StackDeployClient.ps1') -Destination (Join-Path $deployDir 'StackDeployClient.ps1')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\..\OperatorEndpoint.ps1') -Destination (Join-Path $script:Tree 'deploy\OperatorEndpoint.ps1')
    $script:OperatorConfig = Join-Path $script:Base 'endpoints.psd1'
    $script:LockDir = Join-Path $script:Base 'deploy.lock'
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
# [TheHub #62920] STUB_RUNNING_LATER models a deploy that ships while this one
# waits: once the first `docker exec` has answered STUB_RUNNING, every later
# read (exec and inspect) answers STUB_RUNNING_LATER.
$running = $env:STUB_RUNNING
if ($env:STUB_RUNNING_LATER -and (Test-Path -LiteralPath $env:STUB_SWITCH_FILE)) { $running = $env:STUB_RUNNING_LATER }
if ($args[0] -eq 'inspect') {
    if (-not $running) { exit 1 }
    Write-Output "MYKRONOS_BUILD_SHA=$running"
    exit 0
}
if ($args[0] -eq 'exec' -and $args[1] -eq 'mykronos-backend' -and $args[2] -eq 'printenv' -and $args[3] -eq 'MYKRONOS_BUILD_SHA' -and $args.Count -eq 4) {
    if (-not $running -or $env:STUB_EXEC_FAILS) { exit 1 }
    Write-Output $running
    if ($env:STUB_RUNNING_LATER) { New-Item -ItemType File -Path $env:STUB_SWITCH_FILE -Force | Out-Null }
    exit 0
}
exit 1
'@
    $script:SwitchFile = Join-Path $script:Base 'stub-switched'

    function Invoke-Deploy {
        # deploy.ps1 in a child pwsh; returns its exit code, output and the
        # pre-move refusal kind it printed (or $null).
        #   -RunningLater  what production runs after the first exec read
        #                  (a deploy that shipped during this one's wait)
        #   -LedgerBlocked the ledger path is a directory: every write fails
        param([string]$Running, [string[]]$DeployArgs, [switch]$ExecFails, [string]$RunningLater, [switch]$LedgerBlocked)
        Remove-Item -LiteralPath $script:DockerLog, $script:SwitchFile -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $script:Ledger, $script:LockDir -Recurse -Force -ErrorAction SilentlyContinue
        if ($LedgerBlocked) { New-Item -ItemType Directory -Path $script:Ledger -Force | Out-Null }
        $log = Join-Path $script:Base ("run-" + [guid]::NewGuid().ToString('N') + '.log')
        $saved = @{ PATH = $env:PATH; R = $env:STUB_RUNNING; L = $env:STUB_DOCKER_LOG; E = $env:STUB_EXEC_FAILS
            RL = $env:STUB_RUNNING_LATER; SF = $env:STUB_SWITCH_FILE; LD = $env:MYKRONOS_DEPLOY_LOCK_DIR; LT = $env:MYKRONOS_DEPLOY_LOCK_TOKEN
            OC = $env:MYKRONOS_OPERATOR_CONFIG }
        try {
            $env:PATH = "$script:StubDir;$env:PATH"
            $env:STUB_RUNNING = $Running
            $env:STUB_DOCKER_LOG = $script:DockerLog
            $env:STUB_EXEC_FAILS = $(if ($ExecFails) { '1' } else { '' })
            $env:STUB_RUNNING_LATER = $RunningLater
            $env:STUB_SWITCH_FILE = $script:SwitchFile
            $env:MYKRONOS_DEPLOY_LOCK_DIR = $script:LockDir
            $env:MYKRONOS_DEPLOY_LOCK_TOKEN = $null
            $env:MYKRONOS_OPERATOR_CONFIG = $script:OperatorConfig
            & $script:Pwsh -NoProfile -NonInteractive -File $script:Deploy @DeployArgs *> $log
            $code = $LASTEXITCODE
        } finally {
            $env:PATH = $saved.PATH; $env:STUB_RUNNING = $saved.R; $env:STUB_DOCKER_LOG = $saved.L; $env:STUB_EXEC_FAILS = $saved.E
            $env:STUB_RUNNING_LATER = $saved.RL; $env:STUB_SWITCH_FILE = $saved.SF
            $env:MYKRONOS_DEPLOY_LOCK_DIR = $saved.LD; $env:MYKRONOS_DEPLOY_LOCK_TOKEN = $saved.LT
            $env:MYKRONOS_OPERATOR_CONFIG = $saved.OC
        }
        $text = (Get-Content -LiteralPath $log -Raw)
        $kind = $null
        if ($text -match 'DEPLOY-PRE-MOVE-REFUSAL kind=([a-z_]+)') { $kind = $Matches[1] }
        $calls = @(if (Test-Path -LiteralPath $script:DockerLog) { Get-Content -LiteralPath $script:DockerLog })
        $ledger = @(if (Test-Path -LiteralPath $script:Ledger -PathType Leaf) { Get-Content -LiteralPath $script:Ledger | ForEach-Object { $_ | ConvertFrom-Json } })
        return [pscustomobject]@{ Code = $code; Text = $text; Kind = $kind; DockerCalls = $calls; Ledger = $ledger
            LockLeft = (Test-Path -LiteralPath $script:LockDir) }
    }
    $script:Forced = @('-GateWaitMinutes', '0', '-Force', '-ForceReason', 'fixture: an unjudged sha forced through the ratchet')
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
    It 'refuses a short -Tag before the check, as usage: a forward deploy names the full sha (TheHub #62970)' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[1].Substring(0, 12), '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'usage'
        $r.Text | Should -Match '40-character'
        @($r.DockerCalls | Where-Object { $_ -match '^(pull|tag) ' }).Count | Should -Be 0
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
    It 'with no backend container at all (neither exec nor inspect reads a sha), there is nothing to downgrade from: it says so and goes on' {
        # [TheHub #62920] Was -ExecFails with a running sha; a stopped backend
        # now falls back to docker inspect (F3, below), so "nothing to read"
        # is no container at all.
        $r = Invoke-Deploy -Running '' -DeployArgs @('-Tag', $script:C[0], '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'risk_unasked'
        $r.Text | Should -Match 'downgrade check skipped'
    }
    It '-Restore (the ledger-bound rollback) is not asked: it reaches its own ledger check' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:C[0], '-Restore', '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'restore_refused'
        $r.Text | Should -Not -Match 'DOWNGRADE'
    }
}

Describe 'F2: deploy.ps1 checks for a downgrade again once it holds the deploy lock (TheHub #62920)' {
    # The first check runs before the ratchet, whose wait can last 45 minutes.
    # A deploy that ships in that wait (Auto Deploy) can make a forward -Tag a
    # downgrade; -Force overrides the ratchet's baseline_disagrees, so only a
    # second check under the lock stops it. The stub moves production from
    # c1 to c3 right after the first read; the -Tag is c2.

    It 'production moved past the -Tag during the wait: a forced sha is refused under the lock, before any pull' {
        $r = Invoke-Deploy -Running $script:C[0] -RunningLater $script:C[2] -DeployArgs (@('-Tag', $script:C[1]) + $script:Forced)
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -Be 'downgrade_refused'
        $r.Text | Should -Match ('production already contains ' + $script:C[1].Substring(0, 12))
        @($r.DockerCalls | Where-Object { $_ -match '^pull ' }).Count | Should -Be 0
    }
    It 'records the second refusal against the sha that runs now, and says it was made under the lock' {
        $r = Invoke-Deploy -Running $script:C[0] -RunningLater $script:C[2] -DeployArgs (@('-Tag', $script:C[1]) + $script:Forced)
        $line = @($r.Ledger | Where-Object { $_.event -eq 'refused' -and $_.kind -eq 'downgrade_refused' })
        $line.Count | Should -Be 1
        $line[0].deployed | Should -Be $script:C[2]
        $line[0].when | Should -Be 'after_lock'
        @($r.Ledger | Where-Object { $_.event -eq 'deploying' }).Count | Should -Be 0
    }
    It 'releases the lock it took when the second check refuses' {
        $r = Invoke-Deploy -Running $script:C[0] -RunningLater $script:C[2] -DeployArgs (@('-Tag', $script:C[1]) + $script:Forced)
        $r.Kind | Should -Be 'downgrade_refused'
        $r.LockLeft | Should -BeFalse
    }
    It 'control: production did not move: the forced forward sha passes the second check and goes on to the pull' {
        $r = Invoke-Deploy -Running $script:C[0] -DeployArgs (@('-Tag', $script:C[1]) + $script:Forced)
        $r.Kind | Should -Be 'pull_failed'
        $r.Text | Should -Not -CMatch 'DOWNGRADE'
        @($r.DockerCalls | Where-Object { $_ -match '^exec ' }).Count | Should -Be 2
    }
    It '-AllowDowngrade still passes the second check, and records it against the sha that runs now' {
        $r = Invoke-Deploy -Running $script:C[0] -RunningLater $script:C[2] -DeployArgs (@('-Tag', $script:C[1], '-AllowDowngrade') + $script:Forced)
        $r.Kind | Should -Be 'pull_failed'
        $line = @($r.Ledger | Where-Object { $_.event -eq 'downgrade_allowed' })
        $line.Count | Should -Be 1
        $line[0].deployed | Should -Be $script:C[2]
        $line[0].when | Should -Be 'after_lock'
    }
}

Describe 'F3: a stopped backend falls back to docker inspect (TheHub #62920)' {
    It 'docker exec fails but docker inspect reads the running sha: an older -Tag is still refused' {
        $r = Invoke-Deploy -Running $script:C[2] -ExecFails -DeployArgs @('-Tag', $script:C[0], '-GateWaitMinutes', '0')
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -Be 'downgrade_refused'
        $r.Text | Should -Match 'docker inspect'
        $r.Text | Should -Not -Match 'downgrade check skipped'
    }
    It 'the stopped backend''s forward -Tag is not refused' {
        $r = Invoke-Deploy -Running $script:C[0] -ExecFails -DeployArgs @('-Tag', $script:C[2], '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'risk_unasked'
        $r.Text | Should -Not -CMatch 'DOWNGRADE'
        $r.Text | Should -Not -Match 'downgrade check skipped'
    }
}

Describe 'F4: the ledger says what the check found, and an -AllowDowngrade that cannot be recorded does not happen (TheHub #62920)' {
    It 'a downgrade_unverified refusal is recorded with state unknown, not downgrade' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', ('d' * 40), '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'downgrade_unverified'
        $line = @($r.Ledger | Where-Object { $_.kind -eq 'downgrade_unverified' })
        $line.Count | Should -Be 1
        $line[0].state | Should -Be 'unknown'
    }
    It '-AllowDowngrade whose ledger line cannot be written refuses before anything moves' {
        $r = Invoke-Deploy -Running $script:C[2] -LedgerBlocked -DeployArgs @('-Tag', $script:C[0], '-GateWaitMinutes', '0', '-AllowDowngrade')
        $r.Code | Should -Not -Be 0
        $r.Kind | Should -Be 'downgrade_unrecorded'
        $r.Text | Should -Match 'Nothing has been pulled'
    }
    It 'the same with an unknown -Tag: an unrecorded -AllowDowngrade is refused' {
        $r = Invoke-Deploy -Running $script:C[2] -LedgerBlocked -DeployArgs @('-Tag', ('d' * 40), '-GateWaitMinutes', '0', '-AllowDowngrade')
        $r.Kind | Should -Be 'downgrade_unrecorded'
    }
}

Describe 'F5: diverged, and unknown with -AllowDowngrade (TheHub #62920)' {
    It 'a -Tag on another line of history (diverged) is not a downgrade: it says so and goes on to the ratchet' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:Side, '-GateWaitMinutes', '0')
        $r.Kind | Should -Be 'risk_unasked'
        $r.Text | Should -Match 'different lines of history'
        $r.Text | Should -Not -CMatch 'DOWNGRADE'
        @($r.Ledger | Where-Object { $_.kind -like 'downgrade*' -or $_.event -eq 'downgrade_allowed' }).Count | Should -Be 0
    }
    It 'diverged with -AllowDowngrade: there was nothing to allow, and nothing is recorded as allowed' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', $script:Side, '-GateWaitMinutes', '0', '-AllowDowngrade')
        $r.Kind | Should -Be 'risk_unasked'
        @($r.Ledger | Where-Object { $_.event -eq 'downgrade_allowed' }).Count | Should -Be 0
    }
    It 'an unknown -Tag with -AllowDowngrade passes to the ratchet, says it could not rule it out, and records state unknown' {
        $r = Invoke-Deploy -Running $script:C[2] -DeployArgs @('-Tag', ('d' * 40), '-GateWaitMinutes', '0', '-AllowDowngrade')
        $r.Kind | Should -Be 'risk_unasked'
        $r.Text | Should -Match 'DOWNGRADE NOT RULED OUT, ALLOWED'
        $line = @($r.Ledger | Where-Object { $_.event -eq 'downgrade_allowed' })
        $line.Count | Should -Be 1
        $line[0].state | Should -Be 'unknown'
    }
}
