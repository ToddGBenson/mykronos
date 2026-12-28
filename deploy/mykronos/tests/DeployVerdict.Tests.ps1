# TheHub #62424 (FD-4 of epic 61328). The stored deploy verdict: one
# DEPLOY VERDICT block that promote's `deploy-verdict` step prints, bound to
# the digests publish-backend and publish-frontend printed from their kaniko
# steps. The classifier is pure, so every rule is tested here with plain
# values: no Concourse, no network. Run from the repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests"

BeforeAll {
    # TheHub #63313: ConcourseRead.ps1 reads the operator's Concourse setting
    # when it is dot-sourced. No setting here, whatever this host has, so the
    # reader is on today's default.
    $script:SavedConcourseEnv = @{}
    foreach ($n in 'CONCOURSE_URL', 'CONCOURSE_CA_CERT', 'MYKRONOS_OPERATOR_CONFIG') {
        $script:SavedConcourseEnv[$n] = [Environment]::GetEnvironmentVariable($n)
        [Environment]::SetEnvironmentVariable($n, $null)
    }
    $env:MYKRONOS_OPERATOR_CONFIG = Join-Path $TestDrive 'no-operator-config.psd1'
    . (Join-Path $PSScriptRoot '..\DeployVerdict.ps1')

    $script:Sha = 'fcdfff150ad0ad8dd16d43be60b70a04982fab3c'
    $script:Other = '11c9b4a4bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    $script:Back = 'sha256:' + ('b' * 64)
    $script:Front = 'sha256:' + ('f' * 64)
    $script:Hand = 'sha256:' + ('e' * 64)
    $script:Now = 1796176340.0
    $script:Rule = '=' * 50

    function Get-FakePlan {
        # Concourse's /plan shape: task steps carry an id and task.name;
        # hooks nest the same shape (ensure, on_success).
        param([string[]]$Steps, [string]$Prefix = 'p')
        $nodes = @()
        foreach ($s in $Steps) {
            $nodes += [pscustomobject]@{ id = "$Prefix-$s"; task = [pscustomobject]@{ name = $s } }
        }
        $nested = [pscustomobject]@{ id = "$Prefix-hook"; ensure = [pscustomobject]@{
                step = [pscustomobject]@{ id = "$Prefix-get"; get = [pscustomobject]@{ name = 'source' } }
                hook = [pscustomobject]@{ id = "$Prefix-notify"; task = [pscustomobject]@{ name = 'notify' } } } }
        return [pscustomobject]@{ schema = 'exec.v2'; plan = [pscustomobject]@{ id = "$Prefix-root"; do = @($nodes + $nested) } }
    }

    function Get-FakeEventStream {
        # A finished build's event stream: `data:` lines, one log event per
        # payload, ending in `event: end`. Each entry is @(origin, text).
        param([object[]]$Logs = @())
        $lines = New-Object System.Collections.Generic.List[string]
        $n = 0
        $lines.Add('id: 0'); $lines.Add('event: event')
        $lines.Add('data: {"data":{"status":"started","time":1},"event":"status","version":"1.0","event_id":"0"}')
        $lines.Add('')
        foreach ($l in $Logs) {
            $n++
            $ev = @{ data = @{ time = 1; origin = @{ id = $l[0]; source = 'stdout' }; payload = $l[1] }
                event = 'log'; version = '5.1'; event_id = "$n" }
            $lines.Add("id: $n"); $lines.Add('event: event')
            $lines.Add('data: ' + (ConvertTo-Json -InputObject $ev -Compress -Depth 6))
            $lines.Add('')
        }
        $lines.Add('event: end'); $lines.Add('data: ')
        return ($lines -join "`n")
    }

    function Get-FakeBlock {
        param([hashtable]$Change = @{}, [string[]]$Drop = @())
        $b = [ordered]@{ schema = 1; repo = 'ToddGBenson/mykronos'; sha = $script:Sha
            backend = $script:Back; frontend = $script:Front; verdict = 'green' }
        foreach ($k in $Change.Keys) { $b[$k] = $Change[$k] }
        foreach ($k in $Drop) { $b.Remove($k) }
        return "$($script:Rule)`nDEPLOY VERDICT: $(ConvertTo-Json -InputObject $b -Compress)`n$($script:Rule)`n"
    }

    function Get-FakeBuild {
        param([int]$Id, [string]$Job, [string]$Status = 'succeeded', $Ended = ($script:Now - 600))
        return [pscustomobject]@{ id = $Id; name = "$Id"; job_name = $Job; status = $Status; end_time = $Ended }
    }

    function Get-World {
        # A promote that printed one green block from its deploy-verdict
        # step, and two publish builds whose kaniko steps printed the
        # digests it names. Each test changes one thing from here.
        $w = @{
            Builds = @(
                (Get-FakeBuild -Id 10 -Job 'publish-backend'), (Get-FakeBuild -Id 11 -Job 'publish-frontend'),
                (Get-FakeBuild -Id 20 -Job 'oracle-gate'), (Get-FakeBuild -Id 30 -Job 'promote')
            )
            Plans  = @{
                10 = (Get-FakePlan @('resolve-sha', 'kaniko') 'pb')
                11 = (Get-FakePlan @('resolve-sha', 'kaniko') 'pf')
                30 = (Get-FakePlan @('resolve-sha', 'promote-tags', 'deploy-verdict') 'pr')
            }
            Events = @{
                10 = (Get-FakeEventStream @(, @('pb-kaniko', "INFO building`npushed 192.0.2.14:5000/mykronos-backend:$($script:Sha) at $($script:Back)`n")))
                11 = (Get-FakeEventStream @(, @('pf-kaniko', "pushed 192.0.2.14:5000/mykronos-frontend:$($script:Sha) at $($script:Front)`n")))
                30 = (Get-FakeEventStream @(@('pr-promote-tags', "Promoting`n"), @('pr-deploy-verdict', (Get-FakeBlock))))
            }
        }
        return $w
    }

    function Invoke-Classify {
        # No -MaxAge: the classifier's own default, which is what ships.
        param([hashtable]$World, [string]$Sha = $script:Sha, [double]$MaxAge = 0)
        $plans = $World.Plans
        $events = $World.Events
        $ageArg = @{}
        if ($MaxAge -gt 0) { $ageArg['MaxAgeSeconds'] = $MaxAge }
        return Get-DeployVerdictClassification -Sha $Sha -Builds $World.Builds `
            -PlanOf { param($b) $plans[[int]$b.id] }.GetNewClosure() `
            -EventsOf { param($b) $events[[int]$b.id] }.GetNewClosure() `
            -NowEpoch $script:Now @ageArg
    }

    function Initialize-WorldAge {
        # The judgement (oracle-gate #20) ended -Seconds ago, and promote #30,
        # which follows it, five minutes later.
        param([hashtable]$World, [double]$Seconds)
        foreach ($b in $World.Builds) {
            if ($b.job_name -eq 'oracle-gate') { $b.end_time = $script:Now - $Seconds }
            if ($b.job_name -eq 'promote') { $b.end_time = $script:Now - $Seconds + 300 }
        }
    }
}

AfterAll {
    foreach ($n in $script:SavedConcourseEnv.Keys) {
        [Environment]::SetEnvironmentVariable($n, $script:SavedConcourseEnv[$n])
    }
}

Describe 'Get-DeployVerdictClassification: the one clean answer' {

    It 'is clean when promote printed one green block whose digests CI pushed' {
        $v = Invoke-Classify (Get-World)
        $v.State | Should -Be 'clean'
        $v.Kind | Should -Be 'green'
        $v.Backend | Should -Be $script:Back
        $v.Frontend | Should -Be $script:Front
        $v.Build | Should -Be 'promote #30'
        $v.Detail | Should -Match 'publish-backend #10'
        $v.Detail | Should -Match 'publish-frontend #11'
    }

    It 'reads the block from a hook as well as from a plain step' {
        $w = Get-World
        $w.Plans[30] = [pscustomobject]@{ schema = 'exec.v2'; plan = [pscustomobject]@{ id = 'r'; do = @(
                    [pscustomobject]@{ id = 'x'; on_success = [pscustomobject]@{
                            step = [pscustomobject]@{ id = 'pr-promote-tags'; task = [pscustomobject]@{ name = 'promote-tags' } }
                            hook = [pscustomobject]@{ id = 'pr-deploy-verdict'; task = [pscustomobject]@{ name = 'deploy-verdict' } } } }) } }
        (Invoke-Classify $w).State | Should -Be 'clean'
    }
}

Describe 'Get-DeployVerdictClassification: no verdict yet, or none at all' {

    It 'is unjudged/missing when Concourse has no promote build for the sha' {
        $w = Get-World
        $w.Builds = @($w.Builds | Where-Object { $_.job_name -ne 'promote' })
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'missing'
        $v.Detail | Should -Match 'no promote build'
        $v.Backend | Should -BeNullOrEmpty
    }

    It 'is pending while the newest promote is still running' {
        $w = Get-World
        $w.Builds += (Get-FakeBuild -Id 31 -Job 'promote' -Status 'started' -Ended $null)
        $v = Invoke-Classify $w
        $v.State | Should -Be 'pending'
        $v.Kind | Should -Be 'running'
    }

    It 'is unjudged/not-promoted when the newest promote failed, even after an older green one' {
        $w = Get-World
        $w.Builds += (Get-FakeBuild -Id 31 -Job 'promote' -Status 'failed')
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'not-promoted'
        $v.Detail | Should -Match 'promote #31'
    }

    It 'is unasked/unreadable for a build status it does not recognise' {
        $w = Get-World
        $w.Builds = @($w.Builds | Where-Object { $_.job_name -ne 'promote' }) + @(Get-FakeBuild -Id 30 -Job 'promote' -Status 'weird')
        (Invoke-Classify $w).State | Should -Be 'unasked'
    }

    It 'is unjudged/missing when promote has no deploy-verdict step (a pipeline from before #62424)' {
        $w = Get-World
        $w.Plans[30] = Get-FakePlan @('resolve-sha', 'promote-tags') 'pr'
        $v = Invoke-Classify $w
        $v.Kind | Should -Be 'missing'
        $v.Detail | Should -Match 'no `deploy-verdict` step'
    }

    It 'is unjudged/missing when the log was reaped' {
        $w = Get-World
        $w.Events[30] = Get-FakeEventStream @()
        $v = Invoke-Classify $w
        $v.Kind | Should -Be 'missing'
        $v.Detail | Should -Match 'no log events'
    }

    It 'is unjudged/missing for two blocks: two claims are no claim' {
        $w = Get-World
        $w.Events[30] = Get-FakeEventStream @(@('pr-deploy-verdict', (Get-FakeBlock)), @('pr-deploy-verdict', (Get-FakeBlock)))
        $v = Invoke-Classify $w
        $v.Kind | Should -Be 'missing'
        $v.Detail | Should -Match '2 DEPLOY VERDICT blocks'
    }
}

Describe 'Get-DeployVerdictClassification: a block that is not this verdict' {

    It 'ignores a block printed by any other step, however well formed' {
        $w = Get-World
        $w.Events[30] = Get-FakeEventStream @(, @('pr-promote-tags', (Get-FakeBlock)))
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'missing'
        $v.Detail | Should -Match '0 DEPLOY VERDICT blocks'
    }

    It 'is inconsistent when the block names <name>' -TestCases @(
        @{ name = 'another commit'; change = @{ sha = '11c9b4a4bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' }; drop = @(); why = 'names commit' }
        @{ name = 'another repository'; change = @{ repo = 'ToddGBenson/TheHub' }; drop = @(); why = 'names repo' }
        @{ name = 'a backend that is not a digest'; change = @{ backend = 'latest' }; drop = @(); why = 'not a sha256 digest' }
        @{ name = 'an upper-case digest'; change = @{ frontend = 'sha256:' + ('F' * 64) }; drop = @(); why = 'not a sha256 digest' }
        @{ name = 'a verdict that is not green'; change = @{ verdict = 'red' }; drop = @(); why = 'not green' }
        @{ name = 'another schema'; change = @{ schema = 2 }; drop = @(); why = 'schema' }
        @{ name = 'no frontend'; change = @{}; drop = @('frontend'); why = 'not a sha256 digest' }
    ) {
        $w = Get-World
        $w.Events[30] = Get-FakeEventStream @(, @('pr-deploy-verdict', (Get-FakeBlock -Change $change -Drop $drop)))
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'inconsistent'
        $v.Detail | Should -Match $why
    }

    It 'is inconsistent when the block is not JSON' {
        $w = Get-World
        $w.Events[30] = Get-FakeEventStream @(, @('pr-deploy-verdict', "$($script:Rule)`nDEPLOY VERDICT: {not json`n$($script:Rule)`n"))
        (Invoke-Classify $w).Kind | Should -Be 'inconsistent'
    }

    It 'is stale when the judgement (oracle-gate) and the promote after it ended more than the max age ago' {
        $w = Get-World
        Initialize-WorldAge -World $w -Seconds (8 * 86400)
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'stale'
    }

    It 'is inconsistent when a succeeded promote has no end time' {
        $w = Get-World
        $w.Builds = @($w.Builds | Where-Object { $_.job_name -ne 'promote' }) + @(Get-FakeBuild -Id 30 -Job 'promote' -Status 'succeeded' -Ended $null)
        (Invoke-Classify $w).Kind | Should -Be 'inconsistent'
    }
}

Describe 'The verdict age as shipped: 24 hours (PO ruling 2026-12-02, review B1)' {

    It 'pins the shipped maximum at 86400 seconds' {
        $script:DeployVerdictMaxAgeSeconds | Should -Be 86400
        (Get-Command Get-DeployVerdictClassification).Parameters['MaxAgeSeconds'] | Should -Not -BeNullOrEmpty
    }

    It 'Get-DeployVerdict, as shipped, deploys a verdict judged 23 hours ago' {
        $script:W = Get-World
        Initialize-WorldAge -World $script:W -Seconds (23 * 3600)
        Mock Read-ConcourseJson {
            param($Path)
            if ($Path -like '*/versions?filter=ref:*') { return @([pscustomobject]@{ id = 7; version = @{ ref = $script:Sha } }) }
            if ($Path -like '*/versions/7/input_to') { return @($script:W.Builds) }
            if ($Path -match '/builds/(\d+)/plan$') { return $script:W.Plans[[int]$Matches[1]] }
            throw "unexpected $Path"
        }
        Mock Read-ConcourseEvents { param($Path) if ($Path -match '/builds/(\d+)/events$') { return $script:W.Events[[int]$Matches[1]] } }
        $v = Get-DeployVerdict -Sha $script:Sha -NowEpoch $script:Now
        $v.State | Should -Be 'clean'
    }

    It 'Get-DeployVerdict, as shipped, refuses a verdict judged 25 hours ago, and says so in hours' {
        $script:W = Get-World
        Initialize-WorldAge -World $script:W -Seconds (25 * 3600)
        Mock Read-ConcourseJson {
            param($Path)
            if ($Path -like '*/versions?filter=ref:*') { return @([pscustomobject]@{ id = 7; version = @{ ref = $script:Sha } }) }
            if ($Path -like '*/versions/7/input_to') { return @($script:W.Builds) }
            if ($Path -match '/builds/(\d+)/plan$') { return $script:W.Plans[[int]$Matches[1]] }
            throw "unexpected $Path"
        }
        Mock Read-ConcourseEvents { param($Path) if ($Path -match '/builds/(\d+)/events$') { return $script:W.Events[[int]$Matches[1]] } }
        $v = Get-DeployVerdict -Sha $script:Sha -NowEpoch $script:Now
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'stale'
        $v.Detail | Should -Match '\b2[45] hour'
        $v.Detail | Should -Match 'older than 24 hours'
    }

    It 'the classifier, with no -MaxAgeSeconds, is clean at 23 hours and stale at 25 hours' {
        $w = Get-World
        Initialize-WorldAge -World $w -Seconds (23 * 3600)
        (Invoke-Classify $w).State | Should -Be 'clean'
        Initialize-WorldAge -World $w -Seconds (25 * 3600)
        (Invoke-Classify $w).Kind | Should -Be 'stale'
    }
}

Describe 'Get-DeployVerdictClassification: the verdict stands on the judgement, oracle-gate (review B2)' {

    It 'a promote re-run does not reset the clock: judged 25 hours ago, promote re-run a minute ago, is stale' {
        $w = Get-World
        Initialize-WorldAge -World $w -Seconds (25 * 3600)
        $w.Builds += (Get-FakeBuild -Id 50 -Job 'promote' -Ended ($script:Now - 60))
        $w.Plans[50] = Get-FakePlan @('resolve-sha', 'promote-tags', 'deploy-verdict') 'pr2'
        $w.Events[50] = Get-FakeEventStream @(, @('pr2-deploy-verdict', (Get-FakeBlock)))
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'stale'
        $v.Detail | Should -Match 'oracle-gate #20'
        $v.Detail | Should -Match 're-judge'
        $v.Detail | Should -Match 're-run oracle-gate'
        $v.Detail | Should -Not -Match 're-run promote\)'
    }

    It 'is unjudged/not-judged when the newest oracle-gate for the sha failed after promote' {
        $w = Get-World
        $w.Builds += (Get-FakeBuild -Id 40 -Job 'oracle-gate' -Status 'failed' -Ended ($script:Now - 60))
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'not-judged'
        $v.Detail | Should -Match 'oracle-gate #40 failed'
        $v.Backend | Should -BeNullOrEmpty
    }

    It 'is unjudged/not-judged for an errored newest oracle-gate as well' {
        $w = Get-World
        $w.Builds += (Get-FakeBuild -Id 40 -Job 'oracle-gate' -Status 'errored' -Ended ($script:Now - 60))
        (Invoke-Classify $w).Kind | Should -Be 'not-judged'
    }

    It 'is pending while oracle-gate judges the sha again' {
        $w = Get-World
        $w.Builds += (Get-FakeBuild -Id 40 -Job 'oracle-gate' -Status 'started' -Ended $null)
        $v = Invoke-Classify $w
        $v.State | Should -Be 'pending'
        $v.Detail | Should -Match 'oracle-gate #40'
    }

    It 'is unjudged/missing when no oracle-gate build judged the sha' {
        $w = Get-World
        $w.Builds = @($w.Builds | Where-Object { $_.job_name -ne 'oracle-gate' })
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'missing'
        $v.Detail | Should -Match 'no oracle-gate build'
    }

    It 'refuses a verdict printed before the newest judgement: oracle-gate judged the sha again after promote' {
        $w = Get-World
        $w.Builds += (Get-FakeBuild -Id 40 -Job 'oracle-gate' -Ended ($script:Now - 60))
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'stale'
        $v.Detail | Should -Match 'oracle-gate #40'
        $v.Detail | Should -Match 'promote #30'
    }

    It 'is inconsistent when the newest oracle-gate succeeded with no end time' {
        $w = Get-World
        $w.Builds = @($w.Builds | Where-Object { $_.job_name -ne 'oracle-gate' }) + @(Get-FakeBuild -Id 20 -Job 'oracle-gate' -Ended $null)
        (Invoke-Classify $w).Kind | Should -Be 'inconsistent'
    }

    It 'is unasked/unreadable for an oracle-gate status it does not recognise' {
        $w = Get-World
        $w.Builds = @($w.Builds | Where-Object { $_.job_name -ne 'oracle-gate' }) + @(Get-FakeBuild -Id 20 -Job 'oracle-gate' -Status 'weird')
        (Invoke-Classify $w).State | Should -Be 'unasked'
    }

    It 'reads the oracle-gate builds input_to already returned: no further read' {
        $script:W = Get-World
        Mock Read-ConcourseJson {
            param($Path)
            if ($Path -like '*/versions?filter=ref:*') { return @([pscustomobject]@{ id = 7; version = @{ ref = $script:Sha } }) }
            if ($Path -like '*/versions/7/input_to') { return @($script:W.Builds) }
            if ($Path -match '/builds/(\d+)/plan$') { return $script:W.Plans[[int]$Matches[1]] }
            throw "unexpected $Path"
        }
        Mock Read-ConcourseEvents { param($Path) if ($Path -match '/builds/(\d+)/events$') { return $script:W.Events[[int]$Matches[1]] } }
        (Get-DeployVerdict -Sha $script:Sha -NowEpoch $script:Now).State | Should -Be 'clean'
        Should -Invoke Read-ConcourseJson -Times 0 -Exactly -ParameterFilter { $Path -like '*/builds/20/*' }
        Should -Invoke Read-ConcourseEvents -Times 0 -Exactly -ParameterFilter { $Path -like '*/builds/20/*' }
    }
}

Describe 'Get-DeployVerdictClassification: provenance (an image CI did not push is never clean)' {

    It 'is clean when the log shows the registry as ((redacted))' {
        # TheHub #63537: Concourse resolves ((registry)) from Vault, so it
        # redacts the value wherever a step prints it.
        $w = Get-World
        foreach ($id in 10, 11) { $w.Events[$id] = $w.Events[$id].Replace('192.0.2.14:5000/', '((redacted))/') }
        $w.Events[10] | Should -Match ([regex]::Escape('pushed ((redacted))/mykronos-backend:'))
        (Invoke-Classify $w).State | Should -Be 'clean'
    }

    It 'is not-built-by-ci when publish-backend pushed another digest (a hand push under the tag)' {
        $w = Get-World
        $w.Events[30] = Get-FakeEventStream @(, @('pr-deploy-verdict', (Get-FakeBlock -Change @{ backend = $script:Hand })))
        $v = Invoke-Classify $w
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'not-built-by-ci'
        $v.Detail | Should -Match ([regex]::Escape($script:Back))
        $v.Detail | Should -Match ([regex]::Escape($script:Hand))
    }

    It 'is not-built-by-ci when publish-frontend printed no pushed line (a build from before #62424)' {
        $w = Get-World
        $w.Events[11] = Get-FakeEventStream @(, @('pf-kaniko', "INFO built`n"))
        $v = Invoke-Classify $w
        $v.Kind | Should -Be 'not-built-by-ci'
        $v.Detail | Should -Match 'publish-frontend #11'
    }

    It 'is not-built-by-ci when the kaniko step printed two pushed lines' {
        $w = Get-World
        $line = "pushed r/mykronos-backend:$($script:Sha) at $($script:Back)`n"
        $w.Events[10] = Get-FakeEventStream @(@('pb-kaniko', $line), @('pb-kaniko', $line))
        (Invoke-Classify $w).Kind | Should -Be 'not-built-by-ci'
    }

    It 'is not-built-by-ci when the pushed line came from another step' {
        $w = Get-World
        $w.Events[10] = Get-FakeEventStream @(, @('pb-resolve-sha', "pushed r/mykronos-backend:$($script:Sha) at $($script:Back)`n"))
        (Invoke-Classify $w).Kind | Should -Be 'not-built-by-ci'
    }

    It 'is not-built-by-ci when the pushed line names another commit' {
        $w = Get-World
        $w.Events[10] = Get-FakeEventStream @(, @('pb-kaniko', "pushed r/mykronos-backend:$($script:Other) at $($script:Back)`n"))
        (Invoke-Classify $w).Kind | Should -Be 'not-built-by-ci'
    }

    It 'is not-built-by-ci when no publish-backend build succeeded' {
        $w = Get-World
        $w.Builds = @($w.Builds | Where-Object { $_.job_name -ne 'publish-backend' }) + @(Get-FakeBuild -Id 10 -Job 'publish-backend' -Status 'failed')
        (Invoke-Classify $w).Kind | Should -Be 'not-built-by-ci'
    }

    It 'reads the NEWEST succeeded publish build: a re-run that pushed another digest is not-built-by-ci' {
        $w = Get-World
        $w.Builds += (Get-FakeBuild -Id 12 -Job 'publish-backend')
        $w.Plans[12] = Get-FakePlan @('resolve-sha', 'kaniko') 'pb2'
        $w.Events[12] = Get-FakeEventStream @(, @('pb2-kaniko', "pushed r/mykronos-backend:$($script:Sha) at $($script:Hand)`n"))
        (Invoke-Classify $w).Kind | Should -Be 'not-built-by-ci'
    }

    It 'is pending while a publish build for the sha is running again' {
        $w = Get-World
        $w.Builds += (Get-FakeBuild -Id 13 -Job 'publish-frontend' -Status 'started' -Ended $null)
        $v = Invoke-Classify $w
        $v.State | Should -Be 'pending'
        $v.Detail | Should -Match 'publish-frontend'
    }
}

Describe 'Get-DeployVerdict: the reads, and what it does when it cannot read' {

    It 'refuses anything but a full lower-case sha before asking' {
        Mock Read-ConcourseJson { throw 'must not be asked' }
        foreach ($bad in @('fcdfff1', $script:Sha.ToUpperInvariant(), "$($script:Sha)&x=1", '')) {
            $v = Get-DeployVerdict -Sha $bad
            $v.State | Should -Be 'unasked'
            $v.Kind | Should -Be 'unreadable'
        }
        Should -Invoke Read-ConcourseJson -Times 0
    }

    It 'is unasked/unreadable when Concourse does not answer' {
        Mock Read-ConcourseJson { throw 'No connection could be made' }
        $v = Get-DeployVerdict -Sha $script:Sha
        $v.State | Should -Be 'unasked'
        $v.Kind | Should -Be 'unreadable'
        $v.Detail | Should -Match 'No connection'
    }

    It 'is unasked/unreadable when an event stream cannot be read to its end' {
        $script:W = Get-World
        Mock Read-ConcourseJson {
            param($Path)
            if ($Path -like '*/versions?filter=ref:*') { return @([pscustomobject]@{ id = 7; version = @{ ref = $script:Sha } }) }
            if ($Path -like '*/versions/7/input_to') { return @($script:W.Builds) }
            if ($Path -match '/builds/(\d+)/plan$') { return $script:W.Plans[[int]$Matches[1]] }
            throw "unexpected $Path"
        }
        Mock Read-ConcourseEvents { throw 'the event stream did not end within 30 s' }
        $v = Get-DeployVerdict -Sha $script:Sha -NowEpoch $script:Now
        $v.State | Should -Be 'unasked'
        $v.Detail | Should -Match 'did not end'
    }

    It 'asks by the commit, follows the version to its builds, and is clean on a clean world' {
        $script:W = Get-World
        Mock Read-ConcourseJson {
            param($Path)
            if ($Path -like '*/versions?filter=ref:*') { return @([pscustomobject]@{ id = 7; version = @{ ref = $script:Sha } }) }
            if ($Path -like '*/versions/7/input_to') { return @($script:W.Builds) }
            if ($Path -match '/builds/(\d+)/plan$') { return $script:W.Plans[[int]$Matches[1]] }
            throw "unexpected $Path"
        }
        Mock Read-ConcourseEvents { param($Path) if ($Path -match '/builds/(\d+)/events$') { return $script:W.Events[[int]$Matches[1]] } }
        $v = Get-DeployVerdict -Sha $script:Sha -NowEpoch $script:Now
        $v.State | Should -Be 'clean'
        Should -Invoke Read-ConcourseJson -ParameterFilter {
            $Path -eq "/api/v1/teams/main/pipelines/mykronos/resources/source/versions?filter=ref:$($script:Sha)" }
    }

    It 'is unjudged/missing when no source version carries the sha' {
        Mock Read-ConcourseJson { param($Path) if ($Path -like '*filter=ref:*') { return @() } ; throw 'no' }
        $v = Get-DeployVerdict -Sha $script:Sha
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'missing'
    }

    It 'reads the one Concourse setting (loopback by default) and pipeline mykronos; no caller can move it' {
        $script:ConcourseReadBase | Should -Be 'http://127.0.0.1:8080'
        $script:ConcourseReadError | Should -BeNullOrEmpty
        $script:DeployVerdictPipeline | Should -Be 'mykronos'
        foreach ($cmd in @('Get-DeployVerdict', 'Read-ConcourseJson', 'Read-ConcourseEvents')) {
            $names = @((Get-Command $cmd).Parameters.Keys)
            $names | Should -Not -Contain 'ConcourseUrl'
            $names | Should -Not -Contain 'BaseUrl'
            $names | Should -Not -Contain 'Pipeline'
        }
    }

    It 'never lets a proxy choose who answers' {
        $text = Get-Content -Raw (Join-Path $PSScriptRoot '..\ConcourseRead.ps1')
        $text | Should -Match 'UseProxy = \$false'
    }
}

Describe 'Get-PublishedDigest: the publish record a deploy without -Fast pulls (TheHub #62970)' {

    BeforeEach {
        $script:W = Get-World
        $script:Reads = New-Object System.Collections.Generic.List[string]
        Mock Read-ConcourseJson {
            param($Path)
            $script:Reads.Add($Path)
            if ($Path -like '*/versions?filter=ref:*') { return @([pscustomobject]@{ id = 7; version = @{ ref = $script:Sha } }) }
            if ($Path -like '*/versions/7/input_to') { return @($script:W.Builds) }
            if ($Path -match '/builds/(\d+)/plan$') { return $script:W.Plans[[int]$Matches[1]] }
            throw "unexpected $Path"
        }
        Mock Read-ConcourseEvents {
            param($Path)
            $script:Reads.Add($Path)
            if ($Path -match '/builds/(\d+)/events$') { return $script:W.Events[[int]$Matches[1]] }
        }
    }

    It 'is clean with the digests the kaniko steps printed, and reads no verdict' {
        $v = Get-PublishedDigest -Sha $script:Sha
        $v.State | Should -Be 'clean'
        $v.Kind | Should -Be 'published'
        $v.Backend | Should -Be $script:Back
        $v.Frontend | Should -Be $script:Front
        $v.Build | Should -Be 'publish-backend #10 and publish-frontend #11'
        @($script:Reads | Where-Object { $_ -match '/builds/(20|30)/' }) | Should -BeNullOrEmpty
    }
    It 'needs no promote and no judgement: a record is what CI pushed, not that it passed' {
        $script:W.Builds = @($script:W.Builds | Where-Object { $_.job_name -like 'publish-*' })
        (Get-PublishedDigest -Sha $script:Sha).State | Should -Be 'clean'
    }
    It 'is pending while a publish build for the commit is running again' {
        $script:W.Builds += (Get-FakeBuild -Id 12 -Job 'publish-backend' -Status 'started')
        $v = Get-PublishedDigest -Sha $script:Sha
        $v.State | Should -Be 'pending'
        $v.Kind | Should -Be 'running'
        $v.Backend | Should -BeNullOrEmpty
    }
    It 'is not-built-by-ci with no succeeded publish build' {
        $script:W.Builds = @($script:W.Builds | Where-Object { $_.job_name -ne 'publish-frontend' })
        $v = Get-PublishedDigest -Sha $script:Sha
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'not-built-by-ci'
        $v.Detail | Should -Match 'publish-frontend'
    }
    It 'is not-built-by-ci when the kaniko step printed two pushed lines' {
        $script:W.Events[10] = (Get-FakeEventStream @(, @('pb-kaniko', ("pushed 192.0.2.14:5000/mykronos-backend:$($script:Sha) at $($script:Back)`n" +
                        "pushed 192.0.2.14:5000/mykronos-backend:$($script:Sha) at $($script:Hand)`n"))))
        (Get-PublishedDigest -Sha $script:Sha).Kind | Should -Be 'not-built-by-ci'
    }
    It 'reads the newest succeeded build: a re-run that pushed again is what it names' {
        $script:W.Builds += (Get-FakeBuild -Id 13 -Job 'publish-backend')
        $script:W.Plans[13] = (Get-FakePlan @('resolve-sha', 'kaniko') 'pb2')
        $script:W.Events[13] = (Get-FakeEventStream @(, @('pb2-kaniko', "pushed 192.0.2.14:5000/mykronos-backend:$($script:Sha) at $($script:Hand)`n")))
        $v = Get-PublishedDigest -Sha $script:Sha
        $v.State | Should -Be 'clean'
        $v.Backend | Should -Be $script:Hand
    }
    It 'never takes a line another step printed' {
        $script:W.Events[10] = (Get-FakeEventStream @(, @('pb-resolve-sha', "pushed 192.0.2.14:5000/mykronos-backend:$($script:Sha) at $($script:Back)`n")))
        (Get-PublishedDigest -Sha $script:Sha).Kind | Should -Be 'not-built-by-ci'
    }
    It 'is unasked/unreadable when Concourse does not answer' {
        Mock Read-ConcourseJson { throw 'No connection could be made' }
        $v = Get-PublishedDigest -Sha $script:Sha
        $v.State | Should -Be 'unasked'
        $v.Kind | Should -Be 'unreadable'
    }
    It 'is unjudged/missing when no source version carries the sha' {
        Mock Read-ConcourseJson { param($Path) if ($Path -like '*filter=ref:*') { return @() } ; throw 'no' }
        $v = Get-PublishedDigest -Sha $script:Sha
        $v.State | Should -Be 'unjudged'
        $v.Kind | Should -Be 'missing'
    }
    It 'refuses anything but a full lower-case sha before asking' {
        foreach ($bad in @('fcdfff1', $script:Sha.ToUpperInvariant(), "$($script:Sha)&x=1", '')) {
            (Get-PublishedDigest -Sha $bad).State | Should -Be 'unasked'
        }
        Should -Invoke Read-ConcourseJson -Times 0
    }
    It 'takes no address and no pipeline from its caller' {
        $names = @((Get-Command Get-PublishedDigest -ErrorAction Stop).Parameters.Keys)
        $names | Should -Contain 'Sha'
        foreach ($n in @('ConcourseUrl', 'BaseUrl', 'Pipeline', 'Registry')) { $names | Should -Not -Contain $n }
    }
}
