# TheHub #62424 (FD-4 of epic 61328). The 15-minute watch after a fast deploy
# and the switch-back on a breach. The step is pure and the loop takes its
# sampler and its sleep as script blocks, so every rule runs here without
# Docker or a network. Run from the repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests"

BeforeAll {
    . (Join-Path $PSScriptRoot '..\DeployWatch.ps1')

    $script:Sha = 'fcdfff150ad0ad8dd16d43be60b70a04982fab3c'
    $script:Prev = '11c9b4a4bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'

    function Get-FakeBox {
        param([string]$State = 'running', [string]$Health = 'healthy', [int]$Restarts = 0, [bool]$OOM = $false)
        return [pscustomobject]@{ State = $State; Health = $Health; Restarts = $Restarts; OOM = $OOM }
    }

    function Get-FakeSample {
        # A healthy sample of the new stack; each test changes one thing.
        param([hashtable]$Change = @{})
        $s = [ordered]@{ Read = $true; Backend = (Get-FakeBox); Frontend = (Get-FakeBox); Sha = $script:Sha
            HttpOk = $true; Requests = 8; Errors5xx = 0 }
        foreach ($k in $Change.Keys) { $s[$k] = $Change[$k] }
        return [pscustomobject]$s
    }

    function Invoke-StepSequence {
        # Runs the samples through the step from a fresh state; returns the
        # first verdict that is not `continue` (or the last one).
        param([object[]]$Samples)
        $state = New-DeployWatchState -First $Samples[0]
        $step = $null
        foreach ($s in $Samples) {
            $step = Step-DeployWatch -State $state -Sample $s -Sha $script:Sha
            $state = $step.State
            if ($step.Verdict -ne 'continue') { break }
        }
        return $step
    }
}

Describe 'Step-DeployWatch: what counts as a breach' {

    It 'continues on a healthy sample' {
        (Invoke-StepSequence @(Get-FakeSample)).Verdict | Should -Be 'continue'
    }

    # Test cases are built at discovery, before BeforeAll defines Get-FakeBox, so
    # they carry the box's arguments and the test builds it.
    It 'breaches at once on <name>' -TestCases @(
        @{ name = 'an unhealthy backend'; part = 'Backend'; box = @{ Health = 'unhealthy' }; reason = 'unhealthy' }
        @{ name = 'an unhealthy frontend'; part = 'Frontend'; box = @{ Health = 'unhealthy' }; reason = 'unhealthy' }
        @{ name = 'a backend restart'; part = 'Backend'; box = @{ Restarts = 1 }; reason = 'restarted' }
        @{ name = 'an OOM kill'; part = 'Frontend'; box = @{ OOM = $true }; reason = 'oom_killed' }
    ) {
        $step = Invoke-StepSequence @((Get-FakeSample), (Get-FakeSample -Change @{ $part = (Get-FakeBox @box) }))
        $step.Verdict | Should -Be 'breach'
        $step.Reason | Should -Be $reason
        $step.Detail | Should -Not -BeNullOrEmpty
    }

    It 'counts restarts from the first sample, not from zero' {
        $first = Get-FakeSample -Change @{ Backend = (Get-FakeBox -Restarts 2) }
        (Invoke-StepSequence @($first, $first, $first)).Verdict | Should -Be 'continue'
        (Invoke-StepSequence @($first, (Get-FakeSample -Change @{ Backend = (Get-FakeBox -Restarts 3) }))).Reason | Should -Be 'restarted'
    }

    It 'lets one sample of a stopped container pass and breaches on the second' {
        $down = Get-FakeSample -Change @{ Backend = (Get-FakeBox -State 'exited' -Health 'none') }
        (Invoke-StepSequence @((Get-FakeSample), $down)).Verdict | Should -Be 'continue'
        $step = Invoke-StepSequence @((Get-FakeSample), $down, $down)
        $step.Verdict | Should -Be 'breach'
        $step.Reason | Should -Be 'container_down'
    }

    It 'treats a missing container as down' {
        $gone = Get-FakeSample -Change @{ Frontend = (Get-FakeBox -State 'missing' -Health 'none') }
        (Invoke-StepSequence @((Get-FakeSample), $gone, $gone)).Reason | Should -Be 'container_down'
    }

    It 'breaches on the third /healthz miss in a row, and an answer in between resets the count' {
        $miss = Get-FakeSample -Change @{ HttpOk = $false }
        (Invoke-StepSequence @((Get-FakeSample), $miss, $miss)).Verdict | Should -Be 'continue'
        (Invoke-StepSequence @((Get-FakeSample), $miss, $miss, $miss)).Reason | Should -Be 'healthz_unanswered'
        (Invoke-StepSequence @((Get-FakeSample), $miss, $miss, (Get-FakeSample), $miss, $miss)).Verdict | Should -Be 'continue'
    }

    It 'judges the 5xx rate only over enough requests: <name>' -TestCases @(
        @{ name = '4 of 20 is not enough errors'; requests = 20; errors = 4; verdict = 'continue' }
        @{ name = '5 of 40 (12.5%) breaches'; requests = 40; errors = 5; verdict = 'breach' }
        @{ name = '5 of 60 (8.3%) is under the rate'; requests = 60; errors = 5; verdict = 'continue' }
        @{ name = '10 of 19 is too few requests to judge'; requests = 19; errors = 10; verdict = 'continue' }
        @{ name = '20 of 20 breaches'; requests = 20; errors = 20; verdict = 'breach' }
        @{ name = 'an unread log judges nothing'; requests = $null; errors = $null; verdict = 'continue' }
    ) {
        $step = Invoke-StepSequence @((Get-FakeSample), (Get-FakeSample -Change @{ Requests = $requests; Errors5xx = $errors }))
        $step.Verdict | Should -Be $verdict
        if ($verdict -eq 'breach') { $step.Reason | Should -Be 'error_rate' }
    }

    It 'breaches on the fourth unreadable sample in a row, not before' {
        $blind = [pscustomobject]@{ Read = $false }
        (Invoke-StepSequence @((Get-FakeSample), $blind, $blind, $blind)).Verdict | Should -Be 'continue'
        (Invoke-StepSequence @((Get-FakeSample), $blind, $blind, $blind, $blind)).Reason | Should -Be 'unobservable'
    }

    It 'calls another sha running superseded, not a breach: it does not fight another deploy' {
        $step = Invoke-StepSequence @((Get-FakeSample), (Get-FakeSample -Change @{ Sha = $script:Prev }))
        $step.Verdict | Should -Be 'superseded'
        $step.Reason | Should -Be 'superseded'
    }

    It 'does not call a short stamp of the same commit superseded' {
        (Invoke-StepSequence @((Get-FakeSample), (Get-FakeSample -Change @{ Sha = $script:Sha.Substring(0, 12) }))).Verdict | Should -Be 'continue'
    }
}

Describe 'Get-AccessLogCounts: the backend uvicorn access log' {

    It 'counts requests and 5xx, leaves out the health paths and every other line' {
        $lines = @(
            'INFO:     127.0.0.1:49348 - "GET /healthz HTTP/1.1" 200 OK'
            'INFO:     172.16.0.3:40000 - "GET /api/healthz HTTP/1.1" 500 Internal Server Error'
            'INFO:     172.16.0.3:40000 - "GET /api/portfolio?x=1 HTTP/1.1" 200 OK'
            'INFO:     192.168.65.1:5000 - "POST /api/ingest/scan HTTP/1.1" 500 Internal Server Error'
            'INFO:     192.168.65.1:5000 - "POST /api/oracle/evaluate HTTP/1.1" 503 Service Unavailable'
            'INFO:     172.16.0.3:40000 - "GET /api/findings HTTP/1.1" 404 Not Found'
            'ERROR:    Exception in ASGI application'
            'Traceback (most recent call last):'
        )
        $c = Get-AccessLogCounts -Lines $lines
        $c.Requests | Should -Be 4
        $c.Errors5xx | Should -Be 2
    }

    It 'is zero over no lines' {
        $c = Get-AccessLogCounts -Lines @()
        $c.Requests | Should -Be 0
        $c.Errors5xx | Should -Be 0
    }
}

Describe 'Invoke-DeployWatch: fifteen minutes, then held' {

    It 'holds after 60 healthy samples 15 seconds apart' {
        $script:Taken = 0
        $script:Slept = @()
        $w = Invoke-DeployWatch -Sha $script:Sha -Samples 60 -IntervalSeconds 15 `
            -Sampler { $script:Taken++; Get-FakeSample } -Sleep { param($s) $script:Slept += $s }
        $w.Verdict | Should -Be 'held'
        $w.Samples | Should -Be 60
        $script:Taken | Should -Be 61   # the baseline, then 60
        $script:Slept.Count | Should -Be 60
        ($script:Slept | Measure-Object -Sum).Sum | Should -Be 900
    }

    It 'stops at the first breach and samples no further' {
        $script:Taken = 0
        $w = Invoke-DeployWatch -Sha $script:Sha -Samples 60 -IntervalSeconds 15 -Sleep { } -Sampler {
            $script:Taken++
            if ($script:Taken -ge 8) { Get-FakeSample -Change @{ Backend = (Get-FakeBox -Health 'unhealthy') } } else { Get-FakeSample }
        }
        $w.Verdict | Should -Be 'breach'
        $w.Reason | Should -Be 'unhealthy'
        $script:Taken | Should -Be 8
    }

    It 'does not call a watch held that ended blind' {
        $script:Taken = 0
        $w = Invoke-DeployWatch -Sha $script:Sha -Samples 5 -IntervalSeconds 15 -Sleep { } -Sampler {
            $script:Taken++
            if ($script:Taken -eq 6) { [pscustomobject]@{ Read = $false } } else { Get-FakeSample }
        }
        $w.Verdict | Should -Be 'breach'
        $w.Reason | Should -Be 'unobservable'
    }

    It 'reports superseded and stops' {
        $w = Invoke-DeployWatch -Sha $script:Sha -Samples 60 -IntervalSeconds 15 -Sleep { } -Sampler {
            Get-FakeSample -Change @{ Sha = $script:Prev } }
        $w.Verdict | Should -Be 'superseded'
    }

    It 'tells the caller about progress without printing every sample' {
        $script:Said = @()
        Invoke-DeployWatch -Sha $script:Sha -Samples 60 -IntervalSeconds 15 -Sleep { } -Sampler { Get-FakeSample } `
            -Report { param($line) $script:Said += $line } | Out-Null
        $script:Said.Count | Should -BeLessOrEqual 8
        ($script:Said -join "`n") | Should -Match '15 minutes'
    }
}

Describe 'Get-DeployWatchSample: one reading of the host' {

    It 'reads both containers, the stamp, /healthz and the access log' {
        Mock docker {
            $a = $args -join ' '
            $global:LASTEXITCODE = 0
            if ($a -like 'inspect -f *RestartCount*mykronos-backend') { return 'running|healthy|0|false' }
            if ($a -like 'inspect -f *RestartCount*mykronos-frontend') { return 'running|starting|1|false' }
            if ($a -like 'inspect -f *Config.Env*mykronos-backend') { return @('PATH=/x', "MYKRONOS_BUILD_SHA=$($script:Sha)") }
            if ($a -like 'logs --since *mykronos-backend') {
                return @('INFO:     1.2.3.4:5 - "GET /api/x HTTP/1.1" 502 Bad Gateway', 'INFO:     1.2.3.4:5 - "GET /api/y HTTP/1.1" 200 OK')
            }
            $global:LASTEXITCODE = 1
        }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200 } }
        $s = Get-DeployWatchSample -Since ([DateTime]::UtcNow.AddMinutes(-1))
        $s.Read | Should -BeTrue
        $s.Backend.State | Should -Be 'running'
        $s.Backend.Health | Should -Be 'healthy'
        $s.Frontend.Health | Should -Be 'starting'
        $s.Frontend.Restarts | Should -Be 1
        $s.Sha | Should -Be $script:Sha
        $s.HttpOk | Should -BeTrue
        $s.Requests | Should -Be 2
        $s.Errors5xx | Should -Be 1
        Should -Invoke Invoke-WebRequest -ParameterFilter { $Uri -eq 'http://127.0.0.1:8100/healthz' }
    }

    It 'is unreadable when docker answers for neither container' {
        Mock docker { $global:LASTEXITCODE = 1 }
        Mock Invoke-WebRequest { throw 'refused' }
        $s = Get-DeployWatchSample -Since ([DateTime]::UtcNow)
        $s.Read | Should -BeFalse
    }

    It 'calls one missing container missing, and a refused /healthz a miss' {
        Mock docker {
            $a = $args -join ' '
            $global:LASTEXITCODE = 0
            if ($a -like 'inspect -f *RestartCount*mykronos-backend') { return 'running|healthy|0|false' }
            if ($a -like 'inspect -f *Config.Env*mykronos-backend') { return "MYKRONOS_BUILD_SHA=$($script:Sha)" }
            if ($a -like 'logs *') { return @() }
            $global:LASTEXITCODE = 1
        }
        Mock Invoke-WebRequest { throw 'No connection could be made' }
        $s = Get-DeployWatchSample -Since ([DateTime]::UtcNow)
        $s.Read | Should -BeTrue
        $s.Frontend.State | Should -Be 'missing'
        $s.HttpOk | Should -BeFalse
    }
}

Describe 'Invoke-DeploySwitchBack: the way back is the images that ran before' {

    BeforeEach {
        # A host: what each :latest points at, what each container runs (by
        # image id), and the stamp each image carries. compose up runs
        # :latest, except for a container the test keeps where it is.
        $script:PrevBack = 'sha256:' + ('1' * 64)
        $script:PrevFront = 'sha256:' + ('2' * 64)
        $script:NewBack = 'sha256:' + ('b' * 64)
        $script:NewFront = 'sha256:' + ('f' * 64)
        $script:Calls = New-Object System.Collections.Generic.List[string]
        $script:Latest = @{ 'mykronos-backend' = $script:NewBack; 'mykronos-frontend' = $script:NewFront }
        $script:Running = @{ 'mykronos-backend' = $script:NewBack; 'mykronos-frontend' = $script:NewFront }
        $script:StampOf = @{ $script:PrevBack = $script:Prev; $script:PrevFront = $script:Prev
            $script:NewBack = $script:Sha; $script:NewFront = $script:Sha }
        $script:Stuck = @()
        Mock Start-Sleep { }
        Mock docker {
            $a = $args -join ' '
            $script:Calls.Add($a)
            $global:LASTEXITCODE = 0
            if ($a -match '^tag (\S+) (mykronos-(backend|frontend)):latest$') { $script:Latest[$Matches[2]] = $Matches[1]; return }
            if ($a -like 'compose *') {
                foreach ($n in @('mykronos-backend', 'mykronos-frontend')) {
                    if ($script:Stuck -notcontains $n) { $script:Running[$n] = $script:Latest[$n] }
                }
                return
            }
            if ($a -like 'inspect -f *Health.Status*') { return 'healthy' }
            if ($a -like 'inspect -f *State.Status*') { return 'running' }
            if ($a -match '^inspect -f \{\{\.Image\}\} (mykronos-\w+)$') { return $script:Running[$Matches[1]] }
            if ($a -match '^inspect -f .*Config\.Env.* (mykronos-\w+)$') {
                return "MYKRONOS_BUILD_SHA=$($script:StampOf[$script:Running[$Matches[1]]])"
            }
        }
    }

    It 're-tags the previous image ids as :latest, brings compose up and confirms the previous stamp' {
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'C:\x\backend\.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeTrue
        $script:Calls | Should -Contain "tag $($script:PrevBack) mykronos-backend:latest"
        $script:Calls | Should -Contain "tag $($script:PrevFront) mykronos-frontend:latest"
        $tagAt = $script:Calls.IndexOf("tag $($script:PrevFront) mykronos-frontend:latest")
        $upAt = @(0..($script:Calls.Count - 1) | Where-Object { $script:Calls[$_] -like 'compose *up -d*' })[0]
        $upAt | Should -BeGreaterThan $tagAt
        $script:Calls | Where-Object { $_ -like 'pull *' } | Should -BeNullOrEmpty
    }

    It 'confirms BOTH containers after the switch-back: each image id and each stamp (review B3)' {
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'C:\x\backend\.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeTrue
        $upAt = @(0..($script:Calls.Count - 1) | Where-Object { $script:Calls[$_] -like 'compose *up -d*' })[0]
        $after = @($script:Calls | Select-Object -Skip ($upAt + 1))
        foreach ($n in @('mykronos-backend', 'mykronos-frontend')) {
            $after | Should -Contain "inspect -f {{.Image}} $n"
            @($after | Where-Object { $_ -like "inspect -f *Config.Env* $n" }).Count | Should -BeGreaterThan 0
        }
    }

    It 'is not ok when the frontend stays on the new sha: a half switch-back is a failed one (review B3)' {
        $script:Stuck = @('mykronos-frontend')
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'C:\x\backend\.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match 'mykronos-frontend'
        $r.Detail | Should -Match $script:Sha
    }

    It 'is not ok when the frontend runs another image, even one stamped with the previous sha (review B3)' {
        $script:Other = 'sha256:' + ('3' * 64)
        Mock docker {
            $a = $args -join ' '
            $global:LASTEXITCODE = 0
            if ($a -like 'inspect -f *Health.Status*') { return 'healthy' }
            if ($a -eq 'inspect -f {{.Image}} mykronos-backend') { return $script:PrevBack }
            if ($a -eq 'inspect -f {{.Image}} mykronos-frontend') { return $script:Other }
            if ($a -like 'inspect -f *Config.Env* mykronos-*') { return "MYKRONOS_BUILD_SHA=$($script:Prev)" }
        }
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'C:\x\backend\.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match 'mykronos-frontend'
        $r.Detail | Should -Match ([regex]::Escape($script:Other))
        $r.Detail | Should -Match ([regex]::Escape($script:PrevFront))
    }

    It 'is not ok when a container image id cannot be read after the switch-back (review B3)' {
        Mock docker {
            $a = $args -join ' '
            $global:LASTEXITCODE = 0
            if ($a -like 'inspect -f *Health.Status*') { return 'healthy' }
            if ($a -eq 'inspect -f {{.Image}} mykronos-backend') { return $script:PrevBack }
            if ($a -eq 'inspect -f {{.Image}} mykronos-frontend') { $global:LASTEXITCODE = 1; return }
            if ($a -like 'inspect -f *Config.Env* mykronos-*') { return "MYKRONOS_BUILD_SHA=$($script:Prev)" }
        }
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'C:\x\backend\.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match 'mykronos-frontend'
    }

    It 'the reviewer''s stub: backend back on the previous sha, frontend still on the new one, is not ok (review B3)' {
        Mock docker {
            $line = ($args -join ' ')
            $global:LASTEXITCODE = 0
            if ($line -like 'inspect -f {{.State.Health.Status}}*') { return 'healthy' }
            if ($line -like 'inspect -f {{range .Config.Env}}*mykronos-backend') { return "MYKRONOS_BUILD_SHA=$($script:Prev)" }
            if ($line -like 'inspect -f {{range .Config.Env}}*mykronos-frontend') { return "MYKRONOS_BUILD_SHA=$($script:Sha)" }
            return $null
        }
        $r = Invoke-DeploySwitchBack -BackendImage ('sha256:' + '1' * 64) -FrontendImage ('sha256:' + '2' * 64) `
            -PreviousSha $script:Prev -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Not -Match '^running'
    }

    It 'is not ok when the backend does not come back on the previous sha' {
        Mock docker {
            $a = $args -join ' '
            $global:LASTEXITCODE = 0
            if ($a -like 'inspect -f *Health.Status*') { return 'healthy' }
            if ($a -like 'inspect -f *Config.Env*mykronos-backend') { return "MYKRONOS_BUILD_SHA=$($script:Sha)" }
        }
        $r = Invoke-DeploySwitchBack -BackendImage 'sha256:prev-back' -FrontendImage 'sha256:prev-front' `
            -PreviousSha $script:Prev -EnvFile 'C:\x\backend\.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match 'reports'
    }

    It 'is not ok, and says so, when a re-tag fails' {
        Mock docker { $global:LASTEXITCODE = 1 }
        $r = Invoke-DeploySwitchBack -BackendImage 'sha256:gone' -FrontendImage 'sha256:prev-front' `
            -PreviousSha $script:Prev -EnvFile 'C:\x\backend\.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match 'sha256:gone'
    }
}

Describe 'Invoke-DeploySwitchBack: a container compose left created is started, or named (TheHub #63047)' {

    BeforeEach {
        # Incident #37835: the switch-back's compose up recreated the backend on
        # the previous image and only CREATED mykronos-frontend (its depends_on
        # waits for the backend's health, and compose gave up with a non-zero
        # exit). Nothing started it; the UI was down until a hand `docker start`.
        # This host keeps, per container: docker's state, health, image id; per
        # image id: its stamp. compose up runs each :latest; a container named
        # in $script:LeftCreated is only created, and compose exits 1 for it.
        $script:PrevBack = 'sha256:' + ('1' * 64)
        $script:PrevFront = 'sha256:' + ('2' * 64)
        $script:NewBack = 'sha256:' + ('b' * 64)
        $script:NewFront = 'sha256:' + ('f' * 64)
        $script:Calls = New-Object System.Collections.Generic.List[string]
        $script:Latest = @{ 'mykronos-backend' = $script:NewBack; 'mykronos-frontend' = $script:NewFront }
        $script:Box = @{
            'mykronos-backend'  = @{ State = 'running'; Health = 'unhealthy'; Image = $script:NewBack }
            'mykronos-frontend' = @{ State = 'running'; Health = 'healthy'; Image = $script:NewFront }
        }
        $script:StampOf = @{ $script:PrevBack = $script:Prev; $script:PrevFront = $script:Prev
            $script:NewBack = $script:Sha; $script:NewFront = $script:Sha }
        $script:LeftCreated = @('mykronos-frontend')
        $script:StartFails = $false
        Mock Start-Sleep { }
        Mock Write-Host { }
        Mock docker {
            $a = $args -join ' '
            $script:Calls.Add($a)
            $global:LASTEXITCODE = 0
            if ($a -match '^tag (\S+) (mykronos-(backend|frontend)):latest$') { $script:Latest[$Matches[2]] = $Matches[1]; return }
            if ($a -like 'compose *up -d*') {
                $code = 0
                foreach ($n in @('mykronos-backend', 'mykronos-frontend')) {
                    if ($script:LeftCreated -contains $n) {
                        $script:Box[$n] = @{ State = 'created'; Health = $null; Image = $script:Latest[$n] }
                        $code = 1
                    } else {
                        $script:Box[$n] = @{ State = 'running'; Health = 'healthy'; Image = $script:Latest[$n] }
                    }
                }
                $global:LASTEXITCODE = $code
                return
            }
            if ($a -match '^start (mykronos-\w+)$') {
                if ($script:StartFails) { $global:LASTEXITCODE = 1; return }
                $script:Box[$Matches[1]].State = 'running'
                $script:Box[$Matches[1]].Health = 'healthy'
                return $Matches[1]
            }
            if ($a -match '^inspect -f (.+) (mykronos-\w+)$') {
                $fmt = $Matches[1]
                $b = $script:Box[$Matches[2]]
                if (-not $b) { $global:LASTEXITCODE = 1; return }
                # A container never started has no health: the template errors.
                $health = $(if ($b.Health) { $b.Health } else { $null })
                if ($fmt -like '*State.Status*Image*') {
                    return "$($b.State)|$(if ($health) { $health } else { 'none' })|$($b.Image)"
                }
                if ($fmt -like '*Health.Status*') {
                    if (-not $health) { $global:LASTEXITCODE = 1; return }
                    return $health
                }
                if ($fmt -like '*State.Status*') { return $b.State }
                if ($fmt -eq '{{.Image}}') { return $b.Image }
                if ($fmt -like '*Config.Env*') { return "MYKRONOS_BUILD_SHA=$($script:StampOf[$b.Image])" }
            }
            $global:LASTEXITCODE = 1
        }
    }

    It 'AC1: starts the frontend compose left created on the previous image, and both run the previous images' {
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'x.env' -ComposeDir $TestDrive
        $script:Calls | Should -Contain 'start mykronos-frontend'
        $r.Ok | Should -BeTrue -Because $r.Detail
        $script:Box['mykronos-frontend'].State | Should -Be 'running'
        $script:Box['mykronos-frontend'].Image | Should -Be $script:PrevFront
        $script:Box['mykronos-backend'].Image | Should -Be $script:PrevBack
        $r.Detail | Should -Match 'mykronos-frontend'
    }

    It 'F6: starts the BACKEND compose left created on the previous image, and leaves the running frontend alone' {
        $script:LeftCreated = @('mykronos-backend')
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeTrue -Because $r.Detail
        $script:Calls | Should -Contain 'start mykronos-backend'
        $script:Calls | Should -Not -Contain 'start mykronos-frontend'
        $script:Box['mykronos-backend'].State | Should -Be 'running'
        $script:Box['mykronos-backend'].Image | Should -Be $script:PrevBack
        $r.Detail | Should -Match 'started mykronos-backend'
    }

    It 'F6: starts BOTH containers compose left created on their previous images' {
        $script:LeftCreated = @('mykronos-backend', 'mykronos-frontend')
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeTrue -Because $r.Detail
        $script:Calls | Should -Contain 'start mykronos-backend'
        $script:Calls | Should -Contain 'start mykronos-frontend'
        $script:Box['mykronos-backend'].State | Should -Be 'running'
        $script:Box['mykronos-frontend'].State | Should -Be 'running'
        $r.Detail | Should -Match 'started mykronos-backend, mykronos-frontend'
    }

    It 'F4: the success detail gives each container its own stamp, not the backend''s for both' {
        $frontPrev = '22c9b4a4' + ('c' * 32)
        $script:StampOf[$script:PrevFront] = $frontPrev
        $script:LeftCreated = @()
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -PreviousFrontendSha $frontPrev -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeTrue -Because $r.Detail
        $r.Detail | Should -Match 'mykronos-backend on 11c9b4a4bbbb'
        $r.Detail | Should -Match 'mykronos-frontend on 22c9b4a4cccc'
        $r.Detail | Should -Not -Match 'again on both containers'
    }

    It 'N3: a frontend image with no stamp reads (no stamp), not a blank' {
        $script:StampOf[$script:PrevFront] = ''
        $script:LeftCreated = @()
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -PreviousFrontendSha '' -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeTrue -Because $r.Detail
        $r.Detail | Should -Match 'mykronos-frontend on \(no stamp\) again'
        $r.Detail | Should -Not -Match 'on\s{2,}'
    }

    It 'AC1: when the start fails, names the container and the state it was left in' {
        $script:StartFails = $true
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match 'mykronos-frontend created'
        $r.Detail | Should -Match 'mykronos-backend running'
    }

    It 'never starts a created container that is not on the previous image' {
        # compose created the frontend from an image that is neither: it is
        # named, not started.
        $script:Other = 'sha256:' + ('3' * 64)
        $script:StampOf[$script:Other] = '5' * 40
        Mock docker -ParameterFilter { ($args -join ' ') -like 'tag * mykronos-frontend:latest' } {
            $script:Calls.Add(($args -join ' ')); $script:Latest['mykronos-frontend'] = $script:Other; $global:LASTEXITCODE = 0
        }
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'x.env' -ComposeDir $TestDrive
        $script:Calls | Should -Not -Contain 'start mykronos-frontend'
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match 'mykronos-frontend created'
    }

    It 'a compose up that left nothing created is judged by the containers, as before' {
        $script:LeftCreated = @()
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeTrue -Because $r.Detail
        $script:Calls | Should -Not -Contain 'start mykronos-frontend'
    }

    It 'D2: confirms the frontend by its own pre-swap stamp, not the backend''s sha' {
        # The frontend that ran before carried a stamp of its own (another
        # commit than the backend's); the switch-back put exactly that image
        # back, so it is a whole switch-back.
        $frontPrev = '22c9b4a4' + ('c' * 32)
        $script:StampOf[$script:PrevFront] = $frontPrev
        $script:LeftCreated = @()
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -PreviousFrontendSha $frontPrev -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeTrue -Because $r.Detail
    }

    It 'D2: still fails a frontend left on the new sha when its own pre-swap stamp is given' {
        $frontPrev = '22c9b4a4' + ('c' * 32)
        $script:StampOf[$script:PrevFront] = $frontPrev
        $script:LeftCreated = @()
        Mock docker -ParameterFilter { ($args -join ' ') -like 'tag * mykronos-frontend:latest' } {
            $script:Calls.Add(($args -join ' ')); $global:LASTEXITCODE = 0
        }
        $r = Invoke-DeploySwitchBack -BackendImage $script:PrevBack -FrontendImage $script:PrevFront `
            -PreviousSha $script:Prev -PreviousFrontendSha $frontPrev -EnvFile 'x.env' -ComposeDir $TestDrive
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match 'mykronos-frontend'
    }
}

Describe 'Test-SwapImage: the running image is the one the verdict named' {
    # [TheHub #63054, N1] A container's .Image is the local image id (the
    # config digest), not the registry's manifest digest the verdict names, so
    # the swap compares it with the id of the image pulled by that digest.
    BeforeAll {
        $script:NewBack = 'sha256:' + ('c' * 64)
        $script:NewFront = 'sha256:' + ('d' * 64)
        $script:Other = 'sha256:' + ('9' * 64)
        $script:Want = @{ 'mykronos-backend' = $script:NewBack; 'mykronos-frontend' = $script:NewFront }
    }
    BeforeEach {
        $script:RunsBack = $script:NewBack
        $script:RunsFront = $script:NewFront
        Mock docker {
            $a = $args -join ' '
            $global:LASTEXITCODE = 0
            if ($a -eq 'inspect -f {{.Image}} mykronos-backend' -and $script:RunsBack) { return $script:RunsBack }
            if ($a -eq 'inspect -f {{.Image}} mykronos-frontend' -and $script:RunsFront) { return $script:RunsFront }
            $global:LASTEXITCODE = 1
        }
    }

    It 'is Ok when each container runs the image id its verdict digest pulled' {
        $r = Test-SwapImage -Want $script:Want
        $r.Ok | Should -BeTrue -Because $r.Detail
    }
    It 'is not Ok, with reason digest, when a container runs another image' {
        $script:RunsBack = $script:Other
        $r = Test-SwapImage -Want $script:Want
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Be 'digest'
        $r.Detail | Should -Match 'mykronos-backend'
        $r.Detail | Should -Match ([regex]::Escape($script:Other))
    }
    It 'is not Ok when a container''s image id cannot be read' {
        $script:RunsFront = $null
        $r = Test-SwapImage -Want $script:Want
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Be 'digest'
        $r.Detail | Should -Match 'mykronos-frontend.*could not be read'
    }
    It 'is not Ok when the pulled image id it should compare with is missing' {
        $r = Test-SwapImage -Want @{ 'mykronos-backend' = $script:NewBack }
        $r.Ok | Should -BeFalse
        $r.Reason | Should -Be 'digest'
    }
}

Describe 'Get-PulledImageId: the id of the image a digest pulled (TheHub #63054)' {
    It 'reads the local image id of the image pulled by digest' {
        $script:PulledRef = 'localhost:5000/mykronos-backend@sha256:' + ('b' * 64)
        Mock docker {
            $global:LASTEXITCODE = 0
            if (($args -join ' ') -eq "image inspect -f {{.Id}} $($script:PulledRef)") { return ('sha256:' + ('c' * 64)) }
            $global:LASTEXITCODE = 1
        }
        Get-PulledImageId -Ref $script:PulledRef | Should -Be ('sha256:' + ('c' * 64))
    }
    It 'is null when docker cannot read it, or answers something that is not an id' {
        Mock docker { $global:LASTEXITCODE = 1 }
        Get-PulledImageId -Ref 'x@sha256:1' | Should -BeNullOrEmpty
        Mock docker { $global:LASTEXITCODE = 0; return 'Error: No such image' }
        Get-PulledImageId -Ref 'x@sha256:1' | Should -BeNullOrEmpty
    }
}
