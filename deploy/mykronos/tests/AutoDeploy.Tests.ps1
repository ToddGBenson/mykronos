# TheHub #61610. The decision is pure, so every rule is tested here with plain
# values: no Docker, no Concourse, no network. Run from the repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests"

BeforeAll {
    . (Join-Path $PSScriptRoot '..\AutoDeploy.ps1')
    . (Join-Path $PSScriptRoot '..\DeployLock.ps1')

    $script:H = 'fcdfff150ad0ad8dd16d43be60b70a04982fab3c'      # promoted and main head
    $script:Newer = '362d21d0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'  # a later main head
    $script:Prev = '11c9b4a4bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'   # what production runs
    # 2026-11-13 17:00Z is 10:00 in Arizona: outside quiet hours.
    $script:Noon = [DateTime]::SpecifyKind([DateTime]'2026-11-13T17:00:00', 'Utc')

    function Get-GreenInput {
        # Every rule passes. Each test changes one input from here.
        return @{
            PromotedSha   = $script:H
            MainHead      = $script:H
            RunningSha    = $script:Prev
            LockHeld      = $false
            OtherDeployRunning = $false
            VaultSealed   = $false
            VmFreeMB      = 5000
            WindowsFreeMB = 4000
            NowUtc        = $script:Noon
            Attempts      = @()
            RollbackAvailable = $true
            Ratchet       = [pscustomobject]@{ allow = $true; verdict = 'allow'; reasons = @([pscustomobject]@{ code = 'not_raised'; message = 'ok' }) }
            # TheHub #62774: the forward deploy takes -Fast, so a green input has
            # a clean stored verdict and a way back.
            Fast          = $true
            FastVerdict   = [pscustomobject]@{ State = 'clean'; Kind = 'green'; Detail = 'promote #232 (deploy-verdict)'; Build = 'promote #232' }
            WayBack       = $true
            Mode          = 'Live'
        }
    }
}

Describe 'Get-AutoDeployDecision' {

    It 'deploys a promoted main head that is not running (Live executes)' {
        $g = Get-GreenInput; $d = Get-AutoDeployDecision @g
        $d.Action | Should -Be 'Deploy'
        $d.Reason | Should -Be 'ready'
        $d.Sha | Should -Be $script:H
        $d.Execute | Should -BeTrue
        $d.Reasons.Count | Should -Be 0
    }

    It 'decides Deploy but executes nothing in DryRun' {
        $in = Get-GreenInput; $in.Mode = 'DryRun'
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Deploy'
        $d.Execute | Should -BeFalse
        $d.Detail | Should -Match 'DRY RUN'
    }

    It 'defaults to DryRun when no mode is given' {
        $in = Get-GreenInput; $in.Remove('Mode')
        $d = Get-AutoDeployDecision @in
        $d.Mode | Should -Be 'DryRun'
        $d.Execute | Should -BeFalse
    }

    It 'skips when the ratchet could not be asked (D-183 fails closed)' {
        $in = Get-GreenInput; $in.Ratchet = $null
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Skip'
        $d.Reason | Should -Be 'ratchet_unread'
        $d.Execute | Should -BeFalse
    }

    It 'skips when the ratchet answered something that is not a verdict' {
        $in = Get-GreenInput; $in.Ratchet = [pscustomobject]@{ detail = 'Not Found' }
        (Get-AutoDeployDecision @in).Reason | Should -Be 'ratchet_unread'
    }

    It 'skips when the ratchet refused, and names its codes' {
        $in = Get-GreenInput
        $in.Ratchet = [pscustomobject]@{ allow = $false; verdict = 'refuse'
            reasons = @([pscustomobject]@{ code = 'score_raised'; message = 'raises 40 to 42' }) }
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'ratchet_refused'
        $d.Detail | Should -Match 'score_raised'
    }

    It 'treats a string "true" as no allow' {
        $in = Get-GreenInput
        $in.Ratchet = [pscustomobject]@{ allow = 'true'; verdict = 'allow'; reasons = @() }
        (Get-AutoDeployDecision @in).Reason | Should -Be 'ratchet_refused'
    }

    It 'skips when nothing was promoted' {
        $in = Get-GreenInput; $in.PromotedSha = $null
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Skip'
        $d.Reason | Should -Be 'no_promoted_build'
        $d.Execute | Should -BeFalse
    }

    It 'skips a promoted sha that is not a full sha' {
        $in = Get-GreenInput; $in.PromotedSha = 'fcdfff15'
        (Get-AutoDeployDecision @in).Reason | Should -Be 'no_promoted_build'
    }

    It 'waits when main has a newer commit than the last promote' {
        $in = Get-GreenInput; $in.MainHead = $script:Newer
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Skip'
        $d.Reason | Should -Be 'main_ahead_of_promote'
        $d.Detail | Should -Match '362d21d0aaaa'
    }

    It 'skips when main could not be read' {
        $in = Get-GreenInput; $in.MainHead = ''
        (Get-AutoDeployDecision @in).Reason | Should -Be 'main_unread'
    }

    It 'skips a sha production already runs, short or full' {
        $in = Get-GreenInput; $in.RunningSha = $script:H
        (Get-AutoDeployDecision @in).Reason | Should -Be 'already_running'
        $in.RunningSha = $script:H.Substring(0, 12)
        (Get-AutoDeployDecision @in).Reason | Should -Be 'already_running'
    }

    It 'skips when the running sha cannot be read (nothing to roll back to)' {
        $in = Get-GreenInput; $in.RunningSha = $null
        (Get-AutoDeployDecision @in).Reason | Should -Be 'running_unread'
    }

    It 'makes one attempt per sha' {
        $in = Get-GreenInput; $in.Attempts = @($script:Prev, $script:H)
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Skip'
        $d.Reason | Should -Be 'already_attempted'
    }

    It 'is not blocked by an attempt of a different sha' {
        $in = Get-GreenInput; $in.Attempts = @($script:Prev)
        (Get-AutoDeployDecision @in).Action | Should -Be 'Deploy'
    }

    It 'skips while the deploy lock is held' {
        $in = Get-GreenInput; $in.LockHeld = $true
        (Get-AutoDeployDecision @in).Reason | Should -Be 'lock_held'
    }

    It 'skips while TheHub is deploying' {
        $in = Get-GreenInput; $in.OtherDeployRunning = $true
        (Get-AutoDeployDecision @in).Reason | Should -Be 'thehub_deploy_running'
    }

    It 'skips while Vault is sealed' {
        $in = Get-GreenInput; $in.VaultSealed = $true
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'vault_sealed'
        $d.Detail | Should -Match 'vault-unseal'
    }

    It 'treats an unreadable Vault as a skip, not a pass' {
        $in = Get-GreenInput; $in.VaultSealed = $null
        (Get-AutoDeployDecision @in).Reason | Should -Be 'vault_unread'
    }

    It 'skips when the Docker VM is below 4096 MB' {
        $in = Get-GreenInput; $in.VmFreeMB = 4095
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'vm_memory_low'
        $d.Detail | Should -Match '4095'
        $in.VmFreeMB = 4096
        (Get-AutoDeployDecision @in).Action | Should -Be 'Deploy'
    }

    It 'treats an unmeasured VM as a skip' {
        $in = Get-GreenInput; $in.VmFreeMB = $null
        (Get-AutoDeployDecision @in).Reason | Should -Be 'vm_memory_unread'
    }

    It 'skips when Windows is below 1536 MB' {
        $in = Get-GreenInput; $in.WindowsFreeMB = 1535
        (Get-AutoDeployDecision @in).Reason | Should -Be 'windows_memory_low'
        $in.WindowsFreeMB = 1536
        (Get-AutoDeployDecision @in).Action | Should -Be 'Deploy'
    }

    It 'treats unmeasured Windows memory as a skip' {
        $in = Get-GreenInput; $in.WindowsFreeMB = $null
        (Get-AutoDeployDecision @in).Reason | Should -Be 'windows_memory_unread'
    }

    It 'skips in quiet hours (23:30 Arizona)' {
        $in = Get-GreenInput; $in.NowUtc = [DateTime]::SpecifyKind([DateTime]'2026-11-14T06:30:00', 'Utc')
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'quiet_hours'
        $d.Detail | Should -Match '23:30'
    }

    It 'reports every failing rule with the identity rule as the headline' {
        $in = Get-GreenInput
        $in.MainHead = $script:Newer; $in.VaultSealed = $true; $in.VmFreeMB = 100; $in.LockHeld = $true
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'main_ahead_of_promote'
        @($d.Reasons | ForEach-Object { $_.Code }) |
            Should -Be @('main_ahead_of_promote', 'lock_held', 'vault_sealed', 'vm_memory_low')
    }

    It 'lists the checks that passed' {
        $g = Get-GreenInput; $d = Get-AutoDeployDecision @g
        $d.Checks | Should -Contain 'promoted_is_main_head'
        $d.Checks | Should -Contain 'vault_unsealed'
        $d.Checks | Should -Contain 'outside_quiet_hours'
    }
}

Describe 'one attempt per sha, counting only runs that moved the stack (61644)' {
    It 'counts a memo entry that moved the stack or died after starting' {
        foreach ($r in @('started', 'success', 'failed', 'rolled_back', 'rollback_failed', 'timeout')) {
            $in = Get-GreenInput; $in.Attempts = @([pscustomobject]@{ sha = $script:H; result = $r })
            (Get-AutoDeployDecision @in).Reason | Should -Be 'already_attempted' -Because $r
        }
    }
    It 'ignores a not_attempted entry, so the head is retried without editing the memo' {
        $in = Get-GreenInput; $in.Attempts = @([pscustomobject]@{ sha = $script:H; result = 'not_attempted' })
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Deploy'
        $d.Checks | Should -Contain 'not_attempted'
    }
    It 'round-trips through the memo file' {
        $p = Join-Path $TestDrive 'attempts-61644.json'
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'started'
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'not_attempted' -Extra @{ why = 'gate refused' }
        $in = Get-GreenInput; $in.Attempts = @(Read-AutoDeployAttemptList -Path $p)
        (Get-AutoDeployDecision @in).Action | Should -Be 'Deploy'
    }
}

Describe 'a pre-move refusal is not an attempt; a post-move failure is (61644)' {
    BeforeAll {
        $script:DeployPs1 = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\deploy.ps1') -Raw
        $script:WatchPs1 = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw
        function Get-RefusalLog([string]$Kind) {
            return @('Risk gate: asked.',
                "DEPLOY-PRE-MOVE-REFUSAL kind=$Kind (nothing was pulled or changed)",
                'The risk gate refused it. Nothing has been pulled.')
        }
    }

    It 'reads the refusal kind from deploy.ps1''s failing exit and marker line' {
        Get-PreMoveRefusal -Code 1 -Lines (Get-RefusalLog 'risk_refused') | Should -Be 'risk_refused'
        Get-PreMoveRefusal -Code 1 -Lines (Get-RefusalLog 'risk_not_judged') | Should -Be 'risk_not_judged'
        Get-PreMoveRefusal -Code 75 -Lines (Get-RefusalLog 'lock_held') | Should -Be 'lock_held'
    }
    It 'treats exit 75 as the lock even without the line (deploy.ps1''s documented code)' {
        Get-PreMoveRefusal -Code 75 -Lines @('Another MyKronos deploy holds the lock.') | Should -Be 'lock_held'
    }
    It 'needs both: a marker with exit 0 or 124, or a failure without a marker, is not a refusal' {
        Get-PreMoveRefusal -Code 0 -Lines (Get-RefusalLog 'pull_failed') | Should -BeNullOrEmpty
        Get-PreMoveRefusal -Code 124 -Lines (Get-RefusalLog 'risk_refused') | Should -BeNullOrEmpty
        Get-PreMoveRefusal -Code 1 -Lines @('Backend did not become healthy') | Should -BeNullOrEmpty
        Get-PreMoveRefusal -Code 1 -Lines @() | Should -BeNullOrEmpty
        Get-PreMoveRefusal -Code 1 -Lines @('  see DEPLOY-PRE-MOVE-REFUSAL kind=x in the docs') | Should -BeNullOrEmpty
    }

    It 'every kind deploy.ps1 emits is read back by the watcher' {
        # Literal kinds, and the ones the ratchet's refusal assigns to $kind
        # before `Stop-BeforeMove -Kind $kind` (D-183).
        $kinds = @(@([regex]::Matches($script:DeployPs1, 'Stop-BeforeMove -Kind "([a-z_]+)"')) +
            @([regex]::Matches($script:DeployPs1, '\$kind = "([a-z_]+)"')) |
            ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $script:DeployPs1 | Should -Match 'Stop-BeforeMove -Kind \$kind -Message'
        $kinds | Should -Contain 'risk_refused'
        $kinds | Should -Contain 'risk_not_judged'
        $kinds | Should -Contain 'risk_unasked'
        $kinds | Should -Contain 'lock_held'
        $kinds | Should -Contain 'pull_failed'
        foreach ($k in $kinds) {
            $code = $(if ($k -eq 'lock_held') { 75 } else { 1 })
            Get-PreMoveRefusal -Code $code -Lines (Get-RefusalLog $k) | Should -Be $k -Because $k
        }
        $script:DeployPs1 | Should -Match 'Write-Host "DEPLOY-PRE-MOVE-REFUSAL kind=\$Kind \(nothing'
        $script:DeployPs1 | Should -Match 'Stop-BeforeMove -Kind "lock_held" -ExitCode 75'
    }
    It 'deploy.ps1 run as a child prints the marker and fails on a missing backend/.env' {
        $tree = Join-Path $TestDrive 'tree61644'
        New-Item -ItemType Directory -Path (Join-Path $tree 'deploy\mykronos') -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\deploy.ps1') -Destination (Join-Path $tree 'deploy\mykronos\deploy.ps1')
        # [TheHub #63477] The target is read first, and here it is local: the
        # config is a file that does not exist, never the operator's own.
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\StackDeployClient.ps1') -Destination (Join-Path $tree 'deploy\mykronos')
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\..\OperatorEndpoint.ps1') -Destination (Join-Path $tree 'deploy')
        $savedConfig = $env:MYKRONOS_OPERATOR_CONFIG
        $env:MYKRONOS_OPERATOR_CONFIG = Join-Path $TestDrive 'no-such-endpoints.psd1'
        $log = Join-Path $TestDrive 'child61644.log'
        $pw = (Get-Process -Id $PID).Path
        try { & $pw -NoProfile -NonInteractive -File (Join-Path $tree 'deploy\mykronos\deploy.ps1') -Tag $script:H *> $log }
        finally { $env:MYKRONOS_OPERATOR_CONFIG = $savedConfig }
        $code = $LASTEXITCODE
        $code | Should -Not -Be 0
        Get-PreMoveRefusal -Code $code -Lines @(Get-Content -LiteralPath $log) | Should -Be 'env_missing'
    }
    It 'deploy.ps1 refuses only before compose up, and pulls both images before retagging either' {
        $up = $script:DeployPs1.IndexOf('docker compose --env-file $backendEnv up -d')
        $up | Should -BeGreaterThan 0
        $last = $script:DeployPs1.LastIndexOf('Stop-BeforeMove -Kind')
        $last | Should -BeLessThan $up
        # [TheHub #62970] Both paths pull by digest and retag from it: the -Fast
        # block first, then the one without -Fast. In each, the pull's refusal
        # comes before the first retag.
        $retag = 'docker tag $ref "$name`:latest"'
        $script:DeployPs1.IndexOf('Stop-BeforeMove -Kind "pull_failed"') |
            Should -BeLessThan $script:DeployPs1.IndexOf($retag)
        $script:DeployPs1.LastIndexOf('Stop-BeforeMove -Kind "pull_failed"') |
            Should -BeLessThan $script:DeployPs1.LastIndexOf($retag)
        $script:DeployPs1.IndexOf($retag) | Should -BeLessThan $script:DeployPs1.LastIndexOf('Stop-BeforeMove -Kind "pull_failed"')
        # The risk gate refusals go through the marker, not a bare throw.
        $script:DeployPs1 | Should -Not -Match 'Out-Null\s+throw \(\$lines'
    }

    It 'a pre-move refusal is not attempted even when the stack it left was not healthy' {
        $o = Get-AutoDeployOutcome -Code 1 -PreMoveRefusal 'risk_refused' -HealthyOnNew $false `
            -HealthyOnPrevious $false -PreviousKnown $true
        $o.Result | Should -Be 'not_attempted'
        $o.Counted | Should -BeFalse
        $o.Rollback | Should -BeFalse -Because 'nothing moved, so there is nothing to roll back'
        $o.Reason | Should -Be 'risk_refused'
    }
    It 'a post-move failure is one attempt even when the old stack still answers' {
        $o = Get-AutoDeployOutcome -Code 1 -HealthyOnNew $false -HealthyOnPrevious $true -PreviousKnown $true
        $o.Result | Should -Be 'failed'
        $o.Counted | Should -BeTrue
        $o.Rollback | Should -BeFalse
        $o.Reason | Should -BeNullOrEmpty
        $o = Get-AutoDeployOutcome -Code 1 -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true
        $o.Counted | Should -BeTrue; $o.Rollback | Should -BeTrue
    }

    It 'records attempted: false with the reason, and the next tick retries the same sha' {
        $p = Join-Path $TestDrive 'attempts-premove.json'
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'started'
        $o = Get-AutoDeployOutcome -Code 1 -PreMoveRefusal (Get-PreMoveRefusal -Code 1 -Lines (Get-RefusalLog 'risk_refused')) `
            -HealthyOnNew $false -HealthyOnPrevious $true -PreviousKnown $true
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result $o.Result -Extra @{ attempted = $o.Counted; reason = $o.Reason }
        $e = @(Read-AutoDeployAttemptList -Path $p)[0]
        $e.attempted | Should -BeFalse
        $e.reason | Should -Be 'risk_refused'
        $e.result | Should -Be 'not_attempted'
        $in = Get-GreenInput; $in.Attempts = @(Read-AutoDeployAttemptList -Path $p)
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Deploy'
        $d.Sha | Should -Be $script:H
    }
    It 'records a post-move failure as attempted, and the next tick skips the sha' {
        $p = Join-Path $TestDrive 'attempts-postmove.json'
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'started'
        (@(Read-AutoDeployAttemptList -Path $p)[0]).attempted | Should -BeTrue
        $o = Get-AutoDeployOutcome -Code 1 -PreMoveRefusal (Get-PreMoveRefusal -Code 1 -Lines @('Backend did not become healthy')) `
            -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'rolled_back' -Extra @{ attempted = $o.Counted; reason = $o.Reason }
        $e = @(Read-AutoDeployAttemptList -Path $p)[0]
        $e.attempted | Should -BeTrue
        $e.reason | Should -BeNullOrEmpty
        $in = Get-GreenInput; $in.Attempts = @(Read-AutoDeployAttemptList -Path $p)
        (Get-AutoDeployDecision @in).Reason | Should -Be 'already_attempted'
    }
    It 'cannot be talked out of an attempt by an attempted: false on a result that moved' {
        $p = Join-Path $TestDrive 'attempts-lie.json'
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'failed' -Extra @{ attempted = $false }
        (@(Read-AutoDeployAttemptList -Path $p)[0]).attempted | Should -BeTrue
    }

    It 'the watcher carries attempted and the reason into the memo, the Hub run and the JSONL' {
        $script:WatchPs1 | Should -Match '\$preMove = Get-PreMoveRefusal -Code \$code -Lines \$deployLines'
        $script:WatchPs1 | Should -Match 'Get-AutoDeployOutcome -Code \$code -PreMoveRefusal \$preMove'
        $script:WatchPs1 | Should -Match 'attempted = \$outcome\.Counted; reason = \$outcome\.Reason'
        ([regex]::Matches($script:WatchPs1, 'reason = \$outcome\.Reason')).Count | Should -BeGreaterOrEqual 3
    }
}

Describe 'the watcher passes the decision''s full sha (61644)' {
    It 'decides on a 40-character lowercase sha, whatever case Concourse gave' {
        $in = Get-GreenInput; $in.PromotedSha = $script:H.ToUpperInvariant(); $in.MainHead = $script:H
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Deploy'
        $d.Sha | Should -MatchExactly '^[0-9a-f]{40}$'
    }
    It 'hands deploy.ps1 exactly that sha as -Tag' {
        $g = Get-GreenInput; $d = Get-AutoDeployDecision @g
        $a = Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $d.Sha -Registry 'localhost:5000' -RequireFullSha
        $i = [array]::IndexOf($a, '-Tag')
        $a[$i + 1] | Should -MatchExactly '^[0-9a-f]{40}$'
        $a[$i + 1] | Should -BeExactly $script:H
        $a | Should -Contain '-NonInteractive'
    }
    It 'refuses a 12-character or uppercase sha for the forward deploy' {
        { Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:H.Substring(0, 12) -Registry 'r' -RequireFullSha } |
            Should -Throw '*full 40-character lowercase*'
        { Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:H.ToUpperInvariant() -Registry 'r' -RequireFullSha } |
            Should -Throw
    }
    It 'lets a rollback pass the running images'' shorter tag' {
        $a = Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:Prev.Substring(0, 12) -Registry 'r' -Extra @('-GateWaitMinutes', '0')
        $a[-2] | Should -Be '-GateWaitMinutes'
    }
    It 'a rollback is a -Restore, which does not ask the ratchet (D-183)' {
        $a = Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:Prev -Registry 'r' -Extra @('-GateWaitMinutes', '0') -Restore
        $a | Should -Contain '-Restore'
        (Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:H -Registry 'r' -RequireFullSha) | Should -Not -Contain '-Restore'
        $w = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw
        $w | Should -Match "Invoke-DeployScript -Tag \`$previousTag -LogPath \`$rollbackLog -Extra @\('-GateWaitMinutes', '0'\) -Restore"
    }
    It 'the watcher''s forward deploy asks for the full sha' {
        $w = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw
        $w | Should -Match 'Invoke-DeployScript -Tag \$sha -LogPath \$deployLog -RequireFullSha'
        $w | Should -Match 'Get-DeployScriptArgumentList -ScriptPath \$deployScript'
    }
}

Describe 'the retry cap on not_attempted' {
    BeforeAll {
        function Get-NaEntry([int]$Count, [string]$First) {
            return [pscustomobject]@{ sha = $script:H; result = 'not_attempted'; at = $First
                not_attempted_count = $Count; not_attempted_first = $First; not_attempted_last = $First }
        }
    }
    It 'allows three not_attempted runs, then skips with retry_cap' {
        foreach ($c in 1..2) {
            $in = Get-GreenInput; $in.Attempts = @(Get-NaEntry $c '2026-11-13T12:00:00Z')
            (Get-AutoDeployDecision @in).Action | Should -Be 'Deploy' -Because "count $c"
        }
        $in = Get-GreenInput; $in.Attempts = @(Get-NaEntry 3 '2026-11-13T12:00:00Z')
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Skip'
        $d.Reason | Should -Be 'retry_cap'
    }
    It 'lifts the cap 24 h after the first not_attempted run' {
        $in = Get-GreenInput; $in.Attempts = @(Get-NaEntry 3 '2026-11-12T17:00:01Z')
        (Get-AutoDeployDecision @in).Reason | Should -Be 'retry_cap'
        $in.Attempts = @(Get-NaEntry 3 '2026-11-12T17:00:00Z')
        (Get-AutoDeployDecision @in).Action | Should -Be 'Deploy'
    }
    It 'counts up, survives a started entry and rolls over after 24 h in the memo' {
        $p = Join-Path $TestDrive 'attempts-cap.json'
        foreach ($i in 1..3) {
            Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'started'
            Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'not_attempted'
        }
        $e = @(Read-AutoDeployAttemptList -Path $p)[0]
        $e.not_attempted_count | Should -Be 3
        $in = Get-GreenInput; $in.Attempts = @(Read-AutoDeployAttemptList -Path $p); $in.NowUtc = [DateTime]::UtcNow
        (Get-AutoDeployDecision @in).Reason | Should -Be 'retry_cap'
        $old = [pscustomobject]@{ sha = $script:H; result = 'not_attempted'; not_attempted_count = 3
            not_attempted_first = '2026-11-01T00:00:00Z' }
        $t = Get-NotAttemptedTally -Previous $old -NowUtc ([DateTime]::SpecifyKind([DateTime]'2026-11-13T17:00:00', 'Utc'))
        $t.not_attempted_count | Should -Be 1
        $t.not_attempted_first | Should -Be '2026-11-13T17:00:00Z'
    }
    It 'starts a new sha at zero' {
        $in = Get-GreenInput
        $in.Attempts = @([pscustomobject]@{ sha = $script:Prev; result = 'not_attempted'; not_attempted_count = 9
                not_attempted_first = '2026-11-13T12:00:00Z' })
        (Get-AutoDeployDecision @in).Action | Should -Be 'Deploy'
    }
    It 'is a blocking reason: the stuck streak alerts once on it' {
        $s = $null; $alerts = 0
        foreach ($i in 1..8) { $s = Step-AutoDeployStreak -Previous $s -Reason 'retry_cap'; if ($s.Alert) { $alerts++ } }
        $alerts | Should -Be 1
    }
}

Describe 'the rollback supply' {
    It 'skips when the running sha''s images are gone' {
        $in = Get-GreenInput; $in.RollbackAvailable = $false
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Skip'
        $d.Reason | Should -Be 'rollback_unavailable'
    }
    It 'skips when the supply could not be checked' {
        $in = Get-GreenInput; $in.RollbackAvailable = $null
        (Get-AutoDeployDecision @in).Reason | Should -Be 'rollback_unavailable'
    }
    It 'does not ask for a way back when production already runs the sha' {
        $in = Get-GreenInput; $in.RunningSha = $script:H; $in.RollbackAvailable = $false
        (Get-AutoDeployDecision @in).Reason | Should -Be 'already_running'
    }
}

Describe 'Get-RatchetAnswer asks with validated, escaped shas (D-183)' {
    BeforeAll {
        $script:EnvFile = Join-Path $TestDrive 'backend.env'
        Set-Content -LiteralPath $script:EnvFile -Value 'MYKRONOS_VIEWER_TOKEN=t'
    }
    BeforeEach {
        $script:AskedUri = $null
        Mock Invoke-RestMethod { $script:AskedUri = $Uri; [pscustomobject]@{ allow = $true; verdict = 'allow'; reasons = @() } }
    }
    It 'asks for two well-formed shas' {
        $a = Get-RatchetAnswer -Sha $script:H -Deployed $script:Prev -EnvPath $script:EnvFile
        $a.allow | Should -BeTrue
        $script:AskedUri | Should -Be ("http://127.0.0.1:8100/api/oracle/deploy-gate?repo=ToddGBenson%2Fmykronos" +
            "&commit=$($script:H)&deployed=$($script:Prev)")
    }
    It 'does not ask for a sha that is not 7-40 lower-case hex' {
        foreach ($bad in @("$($script:H)&deployed=0000000", 'ABCDEF1', 'abc', 'zzzzzzz')) {
            Get-RatchetAnswer -Sha $bad -Deployed $script:Prev -EnvPath $script:EnvFile | Should -BeNullOrEmpty
        }
        $script:AskedUri | Should -BeNullOrEmpty
    }
    It 'does not ask with a running sha that is not one' {
        Get-RatchetAnswer -Sha $script:H -Deployed 'main&x=1' -EnvPath $script:EnvFile | Should -BeNullOrEmpty
        $script:AskedUri | Should -BeNullOrEmpty
    }
}

Describe 'the watcher says what the deploy gate did (TheHub #63535)' {
    BeforeAll {
        $script:GateEnv = Join-Path $TestDrive 'gate.env'
        Set-Content -LiteralPath $script:GateEnv -Value 'MYKRONOS_VIEWER_TOKEN=not-a-real-token'
        $script:WatchPs1Gate = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw

        function Open-Port {
            $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $l.Start()
            return $l
        }
        function Invoke-GateAnswering([int]$Status, [string]$Body) {
            # A real HTTP answer, so the reading of a non-200 body is the one
            # PowerShell gives and not a mock's idea of it.
            $listener = Open-Port
            $job = Start-ThreadJob -ArgumentList $listener, $Status, $Body -ScriptBlock {
                param($Listener, $Status, $Body)
                $client = $Listener.AcceptTcpClient()
                $stream = $client.GetStream()
                $null = $stream.Read([byte[]]::new(65536), 0, 65536)
                $bytes = [Text.Encoding]::UTF8.GetBytes("HTTP/1.1 $Status X`r`nContent-Type: application/json`r`n" +
                    "Content-Length: $([Text.Encoding]::UTF8.GetByteCount($Body))`r`nConnection: close`r`n`r`n$Body")
                $stream.Write($bytes, 0, $bytes.Length)
                $client.Close()
            }
            try {
                return Get-RatchetAnswer -Sha $script:H -Deployed $script:Prev -EnvPath $script:GateEnv `
                    -PlatformUrl "http://127.0.0.1:$($listener.LocalEndpoint.Port)" -TimeoutSec 20
            } finally {
                $listener.Stop()
                $job | Remove-Job -Force
            }
        }
        function Get-GateDecision($Ratchet) {
            $in = Get-GreenInput; $in.Ratchet = $Ratchet
            return Get-AutoDeployDecision @in
        }
    }

    It 'names a gate that never answers as a timeout, with the seconds it waited' {
        # The connection is accepted by the backlog and no byte ever comes back.
        $listener = Open-Port
        try {
            $r = Get-RatchetAnswer -Sha $script:H -Deployed $script:Prev -EnvPath $script:GateEnv `
                -PlatformUrl "http://127.0.0.1:$($listener.LocalEndpoint.Port)" -TimeoutSec 2
        } finally { $listener.Stop() }
        $d = Get-GateDecision $r
        $d.Action | Should -Be 'Skip'
        $d.Execute | Should -BeFalse
        $d.Reason | Should -Be 'ratchet_timed_out'
        $d.Detail | Should -Match 'deploy gate timed out after [23] s'
        $d.Detail | Should -Not -Match 'could not be asked'
    }

    It 'names an evaluation the server stopped as a timeout, not a refusal' {
        $r = Invoke-GateAnswering 503 '{"detail":{"code":"evaluation_timed_out","message":"Stopped after 45 s."}}'
        $d = Get-GateDecision $r
        $d.Reason | Should -Be 'ratchet_timed_out'
        $d.Detail | Should -Match 'deploy gate timed out after \d+ s'
        $d.Detail | Should -Match 'Stopped after 45 s'
    }

    It 'says when its last question is still running on the server, so it started no new one' {
        $r = Invoke-GateAnswering 503 '{"detail":{"code":"evaluation_in_progress","message":"The evaluation of fcdfff150ad0 is still running."}}'
        $d = Get-GateDecision $r
        $d.Action | Should -Be 'Skip'
        $d.Reason | Should -Be 'ratchet_in_progress'
        $d.Detail | Should -Match 'still running'
        $d.Detail | Should -Match 'no new one was started'
    }

    It 'keeps ratchet_unread for a gate that could not be reached, and names the cause' {
        $listener = Open-Port; $port = $listener.LocalEndpoint.Port; $listener.Stop()
        $r = Get-RatchetAnswer -Sha $script:H -Deployed $script:Prev -EnvPath $script:GateEnv `
            -PlatformUrl "http://127.0.0.1:$port" -TimeoutSec 20
        $d = Get-GateDecision $r
        $d.Reason | Should -Be 'ratchet_unread'
        $d.Detail | Should -Match 'ConnectionError'

        (Get-GateDecision (Invoke-GateAnswering 502 'bad gateway')).Detail | Should -Match 'HTTP 502'
        (Get-GateDecision (Invoke-GateAnswering 401 '{"detail":"no"}')).Detail | Should -Match 'HTTP 401'
        $none = Join-Path $TestDrive 'none.env'; Set-Content -LiteralPath $none -Value 'OTHER=1'
        (Get-GateDecision (Get-RatchetAnswer -Sha $script:H -EnvPath $none)).Detail | Should -Match 'no MYKRONOS_ADMIN_TOKEN'
    }

    It 'never puts the token in what it says about a failure' {
        $odd = Join-Path $TestDrive 'odd.env'
        Set-Content -LiteralPath $odd -Value "MYKRONOS_VIEWER_TOKEN=sekret$([char]0x01)value"
        $r = Get-RatchetAnswer -Sha $script:H -Deployed $script:Prev -EnvPath $odd -PlatformUrl 'http://127.0.0.1:9' -TimeoutSec 5
        $d = Get-GateDecision $r
        $d.Reason | Should -BeIn @('ratchet_unread', 'ratchet_timed_out')
        ($r | ConvertTo-Json -Compress) + $d.Detail | Should -Not -Match 'sekret'
    }

    It 'does not call a gate it never asked unanswered: there was no promoted sha to ask about' {
        $in = Get-GreenInput; $in.PromotedSha = $null; $in.Ratchet = $null
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'no_promoted_build'
        @($d.Reasons.Code) | Should -Contain 'ratchet_not_asked'
        @($d.Reasons.Code) | Should -Not -Contain 'ratchet_unread'
    }

    It 'never reads any of it as a pass' {
        foreach ($outcome in @('timed_out', 'in_progress', 'unread', 'allow', $null)) {
            $d = Get-GateDecision ([pscustomobject]@{ Outcome = $outcome; Detail = 'x'; Seconds = 1 })
            $d.Action | Should -Be 'Skip'
            $d.Checks | Should -Not -Contain 'ratchet_allows'
        }
    }
}

Describe 'the gate''s silence has its own clock (TheHub #63535)' {
    BeforeAll {
        $script:T0 = [DateTime]::SpecifyKind([DateTime]'2026-12-22T03:20:00', 'Utc')
        function Invoke-GateTick($State, [int]$Minute, [string]$Outcome) {
            return Step-GateHealth -Previous $State -Outcome $Outcome -NowUtc $script:T0.AddMinutes($Minute)
        }
        function Get-RoundTrip($State) { return ($State | ConvertTo-Json | ConvertFrom-Json) }
    }

    It 'alerts once when no question was answered for an hour, naming the last answer' {
        $s = Invoke-GateTick $null 0 'answered'
        $alerts = @()
        foreach ($m in 10, 20, 30, 40, 50, 60, 70, 80, 90) {
            $s = Invoke-GateTick (Get-RoundTrip $s) $m 'timed_out'
            if ($s.Alert) { $alerts += $m }
        }
        $alerts | Should -Be @(70)
        $s.LastAnswerAt | Should -Be '2026-12-22T03:20:00Z'
        $s.UnansweredSince | Should -Be '2026-12-22T03:30:00Z'
        $s.Asks | Should -Be 9
    }

    It 'counts every way of not answering as one silence' {
        $s = $null
        foreach ($t in @(0, 'timed_out'), @(20, 'in_progress'), @(40, 'unread')) { $s = Invoke-GateTick $s $t[0] $t[1]; $s.Alert | Should -BeFalse }
        (Invoke-GateTick $s 60 'timed_out').Alert | Should -BeTrue
        $s.LastAnswerAt | Should -BeNullOrEmpty
    }

    It 'is cleared by any answer, and re-arms' {
        $s = $null
        foreach ($m in 0, 10, 20, 30, 40, 50) { $s = Invoke-GateTick $s $m 'timed_out' }
        $s = Invoke-GateTick $s 60 'answered'
        $s.Alert | Should -BeFalse
        $s.UnansweredSince | Should -BeNullOrEmpty
        $hit = @()
        foreach ($m in 70, 80, 90, 100, 110, 120, 130, 140) { $s = Invoke-GateTick $s $m 'timed_out'; if ($s.Alert) { $hit += $m } }
        $hit | Should -Be @(130)
    }

    It 'neither counts nor forgets while there is nothing to ask about' {
        $s = Invoke-GateTick $null 0 'answered'
        foreach ($m in 10, 200, 400) { $s = Invoke-GateTick $s $m 'not_asked'; $s.Alert | Should -BeFalse }
        $s.LastAnswerAt | Should -Be '2026-12-22T03:20:00Z'
        # One failure after a long gap (a night off, a reboot) is not an hour of silence.
        (Invoke-GateTick $s 410 'unread').Alert | Should -BeFalse
    }

    It 'needs three unanswered questions, not two either side of a night asleep' {
        $s = Invoke-GateTick $null 0 'unread'
        $s = Invoke-GateTick $s 480 'unread'
        $s.Alert | Should -BeFalse
        (Invoke-GateTick $s 490 'unread').Alert | Should -BeTrue
    }

    It 'is the only alert for it: the headline streak leaves the gate''s silence alone' {
        foreach ($r in 'ratchet_timed_out', 'ratchet_in_progress', 'ratchet_unread', 'ratchet_not_asked') {
            $s = $null
            foreach ($i in 1..8) { $s = Step-AutoDeployStreak -Previous $s -Reason $r; $s.Alert | Should -BeFalse }
        }
        # A refusal is an answer, and stays the streak's.
        $s = $null; $hit = $false
        foreach ($i in 1..6) { $s = Step-AutoDeployStreak -Previous $s -Reason 'ratchet_refused'; if ($s.Alert) { $hit = $true } }
        $hit | Should -BeTrue
    }
}

Describe 'the watcher keeps the gate''s clock and opens its incident (TheHub #63535)' {
    BeforeAll {
        $script:WatchPath = Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1'
        $ast = [Management.Automation.Language.Parser]::ParseFile($script:WatchPath, [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-GateClock' }, $true)
        if ($fn) { . ([scriptblock]::Create($fn.Extent.Text)) }
        $script:WatchPs1Clock = Get-Content -LiteralPath $script:WatchPath -Raw
        function Open-DeployIncident { param($Ref, $Title, $Detail, $Severity) $script:Opened += @{ Ref = $Ref; Title = $Title; Detail = $Detail }; return $script:HubSays }
    }
    BeforeEach {
        $script:Opened = @(); $script:HubSays = 'opened: #1'
        $gateFile = Join-Path $TestDrive "gate-$([guid]::NewGuid()).json"
        $jsonl = Join-Path $TestDrive "gate-$([guid]::NewGuid()).jsonl"
        $StateDir = "$TestDrive"; $Mode = 'Live'
        $t = [DateTime]::SpecifyKind([DateTime]'2026-12-22T03:20:00', 'Utc')
        $silent = [pscustomobject]@{ Outcome = 'timed_out'; Detail = 'no answer inside 60 s'; Seconds = 60 }
    }

    It 'opens one incident that names the gate and its last answer, whatever the headline is' {
        $null = Invoke-GateClock -Outcome 'answered' -Ratchet $null -NowUtc $t
        foreach ($m in 10, 20, 30, 40, 50, 60, 70, 80) { $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes($m) }
        $script:Opened.Count | Should -Be 1
        $script:Opened[0].Ref | Should -Be 'mykronos-auto-deploy:gate-unanswered'
        $script:Opened[0].Detail | Should -Match 'GET /api/oracle/deploy-gate'
        $script:Opened[0].Detail | Should -Match 'Last answer: 2026-12-22T03:20:00Z'
        $lines = @(Get-Content -LiteralPath $jsonl | ForEach-Object { $_ | ConvertFrom-Json })
        $lines.Count | Should -Be 1
        $lines[0].event | Should -Be 'gate_unanswered'
    }

    It 'tries again on the next tick when the Hub could not be told' {
        foreach ($m in 0, 20, 40) { $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes($m) }
        $script:HubSays = 'not opened: the Hub is down'
        $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes(60)
        $script:HubSays = 'opened: #2'
        $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes(70)
        $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes(80)
        $script:Opened.Count | Should -Be 2
    }

    It 'tells the Hub nothing in DryRun, and leaves the alert for the next Live tick' {
        # DryRun is the default and shares gate.json with the scheduled task: a
        # run by hand just after the hour must not spend the one incident.
        foreach ($m in 0, 20, 40) { $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes($m) }
        $Mode = 'DryRun'
        foreach ($m in 60, 70) { $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes($m) }
        $script:Opened.Count | Should -Be 0
        $Mode = 'Live'
        foreach ($m in 80, 90, 100) { $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes($m) }
        $script:Opened.Count | Should -Be 1
        # One line for each DryRun tick that was due, and the one that was told.
        $lines = @(Get-Content -LiteralPath $jsonl | ForEach-Object { $_ | ConvertFrom-Json })
        @($lines | ForEach-Object { $_.mode }) | Should -Be @('DryRun', 'DryRun', 'Live')
        # Told once, it stays told: a DryRun tick afterwards does not re-arm it.
        $Mode = 'DryRun'
        $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes(110)
        $Mode = 'Live'
        $null = Invoke-GateClock -Outcome 'timed_out' -Ratchet $silent -NowUtc $t.AddMinutes(120)
        $script:Opened.Count | Should -Be 1
    }

    It 'is ticked on every ask, before the decision can leave early, and logged beside it' {
        $ask = $script:WatchPs1Clock.IndexOf('$ratchet = Get-RatchetAnswer')
        $clock = $script:WatchPs1Clock.IndexOf('Invoke-GateClock -Outcome $gateOutcome')
        $early = $script:WatchPs1Clock.IndexOf("reason = 'attempts_unread'")
        $ask | Should -BeGreaterThan 0
        $clock | Should -BeGreaterThan $ask
        $clock | Should -BeLessThan $early
        foreach ($k in 'gate_outcome = ', 'gate_seconds = ', 'gate_last_answer_at = ') { $script:WatchPs1Clock | Should -Match $k }
    }
}

Describe 'Get-AutoDeployOutcome' {
    It 'is success on exit 0 healthy on the new sha' {
        $o = Get-AutoDeployOutcome -Code 0 -HealthyOnNew $true -HealthyOnPrevious $false -PreviousKnown $true
        $o.Result | Should -Be 'success'; $o.Counted | Should -BeTrue; $o.Rollback | Should -BeFalse
    }
    It 'does not roll back a non-zero exit that left both containers healthy on the new sha' {
        $o = Get-AutoDeployOutcome -Code 1 -HealthyOnNew $true -HealthyOnPrevious $false -PreviousKnown $true
        $o.Result | Should -Be 'success_with_warning'; $o.Rollback | Should -BeFalse; $o.Counted | Should -BeTrue
    }
    It 'gives the attempt back when deploy.ps1 refused before anything moved (gate, pull, lock)' {
        foreach ($c in @(@(1, 'risk_refused'), @(1, 'pull_failed'), @(75, 'lock_held'))) {
            $o = Get-AutoDeployOutcome -Code $c[0] -PreMoveRefusal $c[1] -HealthyOnNew $false -HealthyOnPrevious $true -PreviousKnown $true
            $o.Result | Should -Be 'not_attempted'; $o.Counted | Should -BeFalse; $o.Rollback | Should -BeFalse
            $o.Reason | Should -Be $c[1]
        }
    }
    It 'rolls back a changed, unhealthy stack' {
        $o = Get-AutoDeployOutcome -Code 1 -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true
        $o.Result | Should -Be 'failed'; $o.Rollback | Should -BeTrue; $o.Counted | Should -BeTrue
    }
    It 'rolls back on exit 0 when the new stack is not healthy' {
        (Get-AutoDeployOutcome -Code 0 -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true).Rollback | Should -BeTrue
    }
    It 'cannot roll back without a previous tag' {
        $o = Get-AutoDeployOutcome -Code 1 -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $false
        $o.Result | Should -Be 'failed'; $o.Rollback | Should -BeFalse
    }
    It 'leaves a timed-out deploy alone' {
        $o = Get-AutoDeployOutcome -Code 124 -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true
        $o.Result | Should -Be 'timeout'; $o.Rollback | Should -BeFalse; $o.Counted | Should -BeTrue
    }
    It 'rolls back a healthy stack under -SimulateFailedHealth' {
        $o = Get-AutoDeployOutcome -Code 0 -HealthyOnNew $true -HealthyOnPrevious $false -PreviousKnown $true -Simulate $true
        $o.Result | Should -Be 'failed'; $o.Rollback | Should -BeTrue
    }
}

Describe 'Step-AutoDeployStreak' {
    It 'alerts once, on the sixth tick of the same blocking reason' {
        $s = $null; $alerts = 0
        foreach ($i in 1..10) {
            $s = Step-AutoDeployStreak -Previous $s -Reason 'lock_held'
            if ($s.Alert) { $alerts++; $s.Count | Should -Be 6 }
        }
        $alerts | Should -Be 1
        $s.Count | Should -Be 10
    }
    It 'restarts the count when the reason changes' {
        $s = $null
        foreach ($i in 1..5) { $s = Step-AutoDeployStreak -Previous $s -Reason 'lock_held' }
        $s = Step-AutoDeployStreak -Previous $s -Reason 'vault_sealed'
        $s.Count | Should -Be 1
        $s.Alert | Should -BeFalse
    }
    It 'never counts waiting states' {
        foreach ($r in @('ready', 'quiet_hours', 'already_running', 'already_attempted', 'main_ahead_of_promote')) {
            $s = $null
            foreach ($i in 1..8) { $s = Step-AutoDeployStreak -Previous $s -Reason $r; $s.Alert | Should -BeFalse }
        }
    }
    It 're-arms after the streak breaks' {
        $s = $null
        foreach ($i in 1..6) { $s = Step-AutoDeployStreak -Previous $s -Reason 'lock_held' }
        $s = Step-AutoDeployStreak -Previous $s -Reason 'already_running'
        $hit = $false
        foreach ($i in 1..6) { $s = Step-AutoDeployStreak -Previous $s -Reason 'lock_held'; if ($s.Alert) { $hit = $true } }
        $hit | Should -BeTrue
    }
}

Describe 'Test-QuietHour' {
    It 'is quiet from 22:00 Arizona' {
        Test-QuietHour -NowUtc ([DateTime]::SpecifyKind([DateTime]'2026-11-14T05:00:00', 'Utc')) | Should -BeTrue
        Test-QuietHour -NowUtc ([DateTime]::SpecifyKind([DateTime]'2026-11-14T04:59:00', 'Utc')) | Should -BeFalse
    }
    It 'is open again at 07:00 Arizona' {
        Test-QuietHour -NowUtc ([DateTime]::SpecifyKind([DateTime]'2026-11-13T13:59:00', 'Utc')) | Should -BeTrue
        Test-QuietHour -NowUtc ([DateTime]::SpecifyKind([DateTime]'2026-11-13T14:00:00', 'Utc')) | Should -BeFalse
    }
    It 'handles a window that does not wrap midnight' {
        $t = [DateTime]::SpecifyKind([DateTime]'2026-11-13T20:00:00', 'Utc')   # 13:00 AZ
        Test-QuietHour -NowUtc $t -StartHour 12 -EndHour 14 | Should -BeTrue
        Test-QuietHour -NowUtc $t -StartHour 14 -EndHour 16 | Should -BeFalse
    }
}

Describe 'Test-ShaMatch' {
    It 'matches a prefix either way round and refuses junk' {
        Test-ShaMatch 'fcdfff150ad0' 'fcdfff150ad0ad8dd16d43be60b70a04982fab3c' | Should -BeTrue
        Test-ShaMatch 'FCDFFF150AD0AD8DD16D43BE60B70A04982FAB3C' 'fcdfff150ad0' | Should -BeTrue
        Test-ShaMatch 'fcdfff1' '362d21d0aaaa' | Should -BeFalse
        Test-ShaMatch 'fcd' 'fcdfff150ad0' | Should -BeFalse
        Test-ShaMatch '' 'fcdfff150ad0' | Should -BeFalse
    }
}

Describe 'the attempts memo' {
    It 'records a start, replaces it with the result, and reads it back' {
        $p = Join-Path $TestDrive 'attempts.json'
        Read-AutoDeployAttemptList -Path $p | Should -BeNullOrEmpty
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'started'
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'rolled_back'
        $all = @(Read-AutoDeployAttemptList -Path $p)
        $all.Count | Should -Be 1
        $all[0].result | Should -Be 'rolled_back'
    }
    It 'keeps what each run of a sha sent to the stack host, over a retry (TheHub #63619)' {
        $p = Join-Path $TestDrive 'releases.json'
        $sent = { param($id) @{ before = @{ 'mykronos-backend' = @{ digest = 'd'; last = @{ id = $id } } }; steps = @(@{ id = $id; verb = 'check' }) } }
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'not_attempted' -Extra @{ release = (& $sent 'first') }
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'started'
        Save-AutoDeployAttempt -Path $p -Sha $script:H -Result 'success' -Extra @{ release = (& $sent 'second') }
        $one = @(Read-AutoDeployAttemptList -Path $p)[0]
        @($one.releases | ForEach-Object { $_.before.'mykronos-backend'.last.id }) | Should -Be @('first', 'second')
        @($one.releases | ForEach-Object { $_.steps[0].id }) | Should -Be @('first', 'second')
        @($one.PSObject.Properties.Name) | Should -Not -Contain 'release'
    }
    It 'throws on a corrupt memo rather than forgetting every attempt' {
        $p = Join-Path $TestDrive 'bad.json'
        Set-Content -LiteralPath $p -Value '{not json'
        { Read-AutoDeployAttemptList -Path $p } | Should -Throw
    }
}

Describe 'the deploy lock' {
    BeforeEach {
        $env:MYKRONOS_DEPLOY_LOCK_DIR = Join-Path $TestDrive ("lock-" + [guid]::NewGuid().ToString('N'))
        Remove-Item Env:\MYKRONOS_DEPLOY_LOCK_TOKEN -ErrorAction SilentlyContinue
    }
    AfterEach {
        Remove-Item Env:\MYKRONOS_DEPLOY_LOCK_DIR -ErrorAction SilentlyContinue
        Remove-Item Env:\MYKRONOS_DEPLOY_LOCK_TOKEN -ErrorAction SilentlyContinue
    }
    It 'refuses a second holder and frees on release' {
        $a = Enter-MykronosDeployLock -Holder 'first'
        $a.Acquired | Should -BeTrue
        $a.Owned | Should -BeTrue
        $b = Enter-MykronosDeployLock -Holder 'second'
        $b.Acquired | Should -BeFalse
        $b.Owner.holder | Should -Be 'first'
        Exit-MykronosDeployLock $a
        (Enter-MykronosDeployLock -Holder 'third').Acquired | Should -BeTrue
    }
    It 'lets the holder''s child proceed without releasing the lock' {
        $parent = Enter-MykronosDeployLock -Holder 'watcher'
        $env:MYKRONOS_DEPLOY_LOCK_TOKEN = $parent.Token
        $child = Enter-MykronosDeployLock -Holder 'deploy.ps1'
        $child.Acquired | Should -BeTrue
        $child.Owned | Should -BeFalse
        Exit-MykronosDeployLock $child
        Test-Path -LiteralPath $parent.Path | Should -BeTrue
        Exit-MykronosDeployLock $parent
        Test-Path -LiteralPath $parent.Path | Should -BeFalse
    }
    It 'does not let a wrong token in' {
        $parent = Enter-MykronosDeployLock -Holder 'watcher'
        $env:MYKRONOS_DEPLOY_LOCK_TOKEN = 'not-the-token'
        (Enter-MykronosDeployLock -Holder 'deploy.ps1').Acquired | Should -BeFalse
        Exit-MykronosDeployLock $parent
    }
}

Describe 'the forward deploy takes the fast path (TheHub #62424)' {
    BeforeAll {
        $script:DeployPs1Fast = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\deploy.ps1') -Raw
        $script:WatchPs1 = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw
    }
    It 'adds -Fast to a forward deploy when asked, beside the registry the verdict was printed for' {
        $a = Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:H -Registry 'localhost:5000' -RequireFullSha -Fast
        $a | Should -Contain '-Fast'
        $a[[array]::IndexOf($a, '-Registry') + 1] | Should -Be 'localhost:5000'
        $a[[array]::IndexOf($a, '-Tag') + 1] | Should -BeExactly $script:H
    }
    It 'never adds -Fast unless asked' {
        Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:H -Registry 'r' -RequireFullSha | Should -Not -Contain '-Fast'
    }
    It 'refuses -Fast with -Restore: the way back never waits on a verdict' {
        { Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:Prev -Registry 'r' -Restore -Fast } |
            Should -Throw '*-Restore*'
    }
    It 'refuses -Fast without the full sha the verdict names' {
        { Get-DeployScriptArgumentList -ScriptPath 'deploy.ps1' -Tag $script:H.Substring(0, 12) -Registry 'r' -Fast } |
            Should -Throw '*40-character*'
    }
    It 'the watcher passes -Fast on its forward deploy only, and -NoFast takes the waiting path back' {
        $script:WatchPs1 | Should -Match '\[switch\]\$NoFast'
        $script:WatchPs1 | Should -Match 'Invoke-DeployScript -Tag \$sha -LogPath \$deployLog -RequireFullSha -Fast:\(-not \$NoFast\)'
        $script:WatchPs1 | Should -Match "Invoke-DeployScript -Tag \`$previousTag -LogPath \`$rollbackLog -Extra @\('-GateWaitMinutes', '0'\) -Restore\r?\n"
        $script:WatchPs1 | Should -Match 'param\(\[string\]\$Tag, \[string\]\$LogPath, \[string\[\]\]\$Extra = @\(\), \[switch\]\$RequireFullSha, \[switch\]\$Restore, \[switch\]\$Fast\)'
    }
    It 'reads back every kind the fast path refuses with, as a pre-move refusal' {
        foreach ($k in @('digest_unverified', 'no_way_back', 'image_mismatch')) {
            $script:DeployPs1Fast | Should -Match ('Stop-BeforeMove -Kind "' + $k + '"')
            Get-PreMoveRefusal -Code 1 -Lines @("DEPLOY-PRE-MOVE-REFUSAL kind=$k (nothing was pulled or changed)") | Should -Be $k
        }
    }
    It 'deploy.ps1 takes -Fast as an opt-in switch, so a call without it is today''s path' {
        $script:DeployPs1Fast | Should -Match '\[switch\]\$Fast'
        $script:DeployPs1Fast | Should -Not -Match '\[switch\]\$Fast\s*=\s*\$true'
    }
}

Describe 'deploy.ps1 -Fast''s own refusals are decided before it runs (TheHub #62774)' {
    # The forward deploy takes -Fast, which refuses before anything moves when the
    # stored verdict is not clean (digest_unverified) or the running image ids cannot
    # be kept as its way back (no_way_back). The decision asks the same questions,
    # so it never says Deploy for a sha -Fast would refuse.
    BeforeAll {
        function Get-FastVerdictAnswer {
            param([string]$State = 'clean', [string]$Kind = 'green',
                [string]$Detail = 'promote #233 (deploy-verdict) for fcdfff150ad0: backend sha256:aa, frontend sha256:bb')
            return [pscustomobject]@{ State = $State; Kind = $Kind; Detail = $Detail; Backend = $null; Frontend = $null; Build = 'promote #233' }
        }
        function Get-FastInput {
            $in = Get-GreenInput
            $in.Fast = $true
            $in.FastVerdict = Get-FastVerdictAnswer
            $in.WayBack = $true
            return $in
        }
        $script:Stale = 'oracle-gate #88 for fcdfff150ad0 ended 2026-11-12T10:00:00Z, more than 24 h ago'
    }

    It 'deploys when the stored verdict is clean and the running images can be kept as the way back' {
        $in = Get-FastInput
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Deploy'
        $d.Execute | Should -BeTrue
        $d.Checks | Should -Contain 'verdict_clean'
        $d.Checks | Should -Contain 'way_back'
    }

    It 'skips a sha whose stored verdict is still being computed, and says what -Fast would do' {
        $in = Get-FastInput
        $in.FastVerdict = Get-FastVerdictAnswer -State 'pending' -Kind 'running' -Detail 'promote #234 is still running for fcdfff150ad0'
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Skip'
        $d.Reason | Should -Be 'verdict_pending'
        $d.Detail | Should -Match 'promote #234'
        $d.Detail | Should -Match 'digest_unverified'
        $d.Execute | Should -BeFalse
    }

    It 'skips a sha whose stored verdict is not clean, for every kind the reader gives' {
        foreach ($k in @('missing', 'not-promoted', 'not-judged', 'inconsistent', 'stale', 'not-built-by-ci')) {
            $in = Get-FastInput
            $in.FastVerdict = Get-FastVerdictAnswer -State 'unjudged' -Kind $k -Detail "the reader's words for $k"
            $d = Get-AutoDeployDecision @in
            $d.Action | Should -Be 'Skip' -Because $k
            $d.Reason | Should -Be 'verdict_unjudged' -Because $k
            $d.Detail | Should -Match ([regex]::Escape($k))
            $d.Detail | Should -Match ([regex]::Escape("the reader's words for $k"))
        }
    }

    It 'fails closed: a verdict that could not be read is a skip, never a pass' {
        $unread = @(
            (Get-FastVerdictAnswer -State 'unasked' -Kind 'unreadable' -Detail 'Concourse at http://127.0.0.1:8080 could not be read'),
            $null,
            [pscustomobject]@{ verdict = 'green' },
            'clean'
        )
        foreach ($v in $unread) {
            $in = Get-FastInput
            $in.FastVerdict = $v
            $d = Get-AutoDeployDecision @in
            $d.Action | Should -Be 'Skip' -Because "$v"
            $d.Reason | Should -Be 'verdict_unread' -Because "$v"
            $d.Execute | Should -BeFalse
        }
    }

    It 'skips when the running images cannot be kept as the way back (no_way_back)' {
        foreach ($w in @($false, $null, 'True', 1)) {
            $in = Get-FastInput
            $in.WayBack = $w
            $d = Get-AutoDeployDecision @in
            $d.Action | Should -Be 'Skip' -Because "WayBack '$w'"
            $d.Reason | Should -Be 'no_way_back' -Because "WayBack '$w'"
            $d.Detail | Should -Match 'switch back'
        }
    }

    It 'asks neither question when the forward deploy does not take -Fast (-NoFast)' {
        $in = Get-GreenInput
        $in.Fast = $false
        $in.FastVerdict = $null
        $in.WayBack = $null
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Deploy'
        @($d.Reasons).Count | Should -Be 0
    }

    It 'requires both answers when the caller does not say (fails closed by default)' {
        $in = Get-GreenInput
        foreach ($k in @('Fast', 'FastVerdict', 'WayBack')) { $in.Remove($k) }
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Skip'
        @($d.Reasons | ForEach-Object { $_.Code }) | Should -Contain 'verdict_unread'
        @($d.Reasons | ForEach-Object { $_.Code }) | Should -Contain 'no_way_back'
    }

    It 'does not ask about a sha production already runs' {
        $in = Get-FastInput
        $in.RunningSha = $script:H
        $in.FastVerdict = $null
        $in.WayBack = $null
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'already_running'
        $codes = @($d.Reasons | ForEach-Object { $_.Code })
        $codes | Should -Not -Contain 'verdict_unread'
        $codes | Should -Not -Contain 'no_way_back'
    }

    It 'heads the line with the refused verdict, ahead of the host checks, so the line says why' {
        $in = Get-FastInput
        $in.FastVerdict = Get-FastVerdictAnswer -State 'unjudged' -Kind 'stale' -Detail $script:Stale
        $in.VmFreeMB = 100
        $in.NowUtc = [DateTime]::SpecifyKind([DateTime]'2026-11-14T06:30:00', 'Utc')
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'verdict_unjudged'
        @($d.Reasons | ForEach-Object { $_.Code }) | Should -Be @('verdict_unjudged', 'vm_memory_low', 'quiet_hours')
    }

    It 'keeps already_attempted at the head when an attempted sha''s verdict goes stale or its way back goes' {
        # One attempt per sha is a wait. A verdict that goes stale after the
        # attempt (or a way back lost after a rollback) must not head the line
        # with a refusal, or the watcher counts a stuck streak and alerts.
        $answers = @(
            @{ FastVerdict = (Get-FastVerdictAnswer -State 'unjudged' -Kind 'stale' -Detail $script:Stale); WayBack = $true },
            @{ FastVerdict = (Get-FastVerdictAnswer -State 'unasked' -Kind 'unreadable' -Detail 'Concourse could not be read'); WayBack = $true },
            @{ FastVerdict = (Get-FastVerdictAnswer); WayBack = $false }
        )
        foreach ($a in $answers) {
            $in = Get-FastInput
            $in.Attempts = @([pscustomobject]@{ sha = $script:H; result = 'rolled_back' })
            $in.FastVerdict = $a.FastVerdict
            $in.WayBack = $a.WayBack
            $d = Get-AutoDeployDecision @in
            $d.Action | Should -Be 'Skip'
            $d.Reason | Should -Be 'already_attempted' -Because "verdict $($a.FastVerdict.State), way back $($a.WayBack)"
            $codes = @($d.Reasons | ForEach-Object { $_.Code })
            $codes | Should -Not -Contain 'verdict_unjudged'
            $codes | Should -Not -Contain 'verdict_unread'
            $codes | Should -Not -Contain 'no_way_back'
            $s = $null
            foreach ($i in 1..8) { $s = Step-AutoDeployStreak -Previous $s -Reason $d.Reason; $s.Alert | Should -BeFalse }
        }
    }

    It 'writes the skip and the reader''s reason on the decision line in decisions.jsonl' {
        $p = Join-Path $TestDrive 'decisions-62774.jsonl'
        $in = Get-FastInput
        $in.FastVerdict = Get-FastVerdictAnswer -State 'unjudged' -Kind 'stale' -Detail $script:Stale
        $d = Get-AutoDeployDecision @in
        Write-AutoDeployJsonl -Path $p -Entry @{ event = 'decision'; mode = 'Live'; action = $d.Action; reason = $d.Reason
            detail = $d.Detail; reasons = @($d.Reasons | ForEach-Object { $_.Code }); checks = @($d.Checks); sha = $d.Sha }
        $line = Get-Content -LiteralPath $p | Select-Object -Last 1 | ConvertFrom-Json
        $line.action | Should -Be 'Skip'
        $line.reason | Should -Be 'verdict_unjudged'
        $line.sha | Should -Be $script:H
        $line.detail | Should -Match 'more than 24 h ago'
    }

    It 'reports a refused or unread verdict and a missing way back as stuck; a pending verdict is a wait' {
        foreach ($r in @('verdict_unjudged', 'verdict_unread', 'no_way_back')) {
            $s = $null; $alerts = 0
            foreach ($i in 1..8) { $s = Step-AutoDeployStreak -Previous $s -Reason $r; if ($s.Alert) { $alerts++ } }
            $alerts | Should -Be 1 -Because $r
        }
        $s = $null
        foreach ($i in 1..8) { $s = Step-AutoDeployStreak -Previous $s -Reason 'verdict_pending'; $s.Alert | Should -BeFalse }
    }

    It 'decides every refusal deploy.ps1 -Fast makes from what it reads before the pull' {
        $deployPs1 = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\deploy.ps1') -Raw
        $from = $deployPs1.IndexOf('$fastVerdict = Get-DeployVerdict -Sha $Tag')
        $from | Should -BeGreaterThan 0
        $to = $deployPs1.IndexOf('if ($Restore) {', $from)
        $to | Should -BeGreaterThan $from
        # [TheHub #63054, N6] The way back is read under the deploy lock, so
        # its refusal is pinned from there, up to the deploying ledger line.
        $wayFrom = $deployPs1.IndexOf('$switchBack = Get-SwitchBackImage')
        $wayFrom | Should -BeGreaterThan $deployPs1.IndexOf('$deployLock = Enter-MykronosDeployLock')
        $wayTo = $deployPs1.IndexOf('$deployingNonce = ', $wayFrom)
        $wayTo | Should -BeGreaterThan $wayFrom
        # Every refusal in the -Fast block, pinned as "kind <= the if that guards
        # it". A new kind, a second refusal of an old kind, or a new condition
        # on an old kind changes this list, so the decision is revisited.
        $lines = @($deployPs1.Substring($from, $to - $from) -split '\r?\n') +
            @($deployPs1.Substring($wayFrom, $wayTo - $wayFrom) -split '\r?\n')
        $refusals = New-Object System.Collections.Generic.List[string]
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match 'Stop-BeforeMove -Kind "([a-z_]+)"') {
                $kind = $Matches[1]
                $guard = '(none)'
                for ($j = $i - 1; $j -ge 0; $j--) {
                    if ($lines[$j] -match '^\s*if \((.+)\) \{\s*$') { $guard = $Matches[1]; break }
                }
                $refusals.Add("$kind <= $guard")
            }
        }
        @($refusals) | Should -Be @(
            'digest_unverified <= $fastVerdict.State -ne "clean"',
            'no_way_back <= -not $switchBack -or -not $previousSha'
        )
        # Nothing else in the block stops a deploy: no throw, no exit.
        @($lines | Where-Object { $_ -match '^\s*(throw|exit)\b' }).Count | Should -Be 0
        # Each condition, read by the decision. A state that is not clean is a
        # skip (verdict_*); no switch-back image is no_way_back; no previous
        # sha is running_unread (deploy.ps1 and Get-RunningSha both read
        # MYKRONOS_BUILD_SHA by the same 7-40 hex pattern).
        foreach ($s in @('pending', 'unjudged', 'unasked', 'anything-else')) {
            $in = Get-FastInput; $in.FastVerdict = Get-FastVerdictAnswer -State $s -Kind 'missing'
            (Get-AutoDeployDecision @in).Action | Should -Be 'Skip' -Because "state $s"
        }
        $in = Get-FastInput; $in.FastVerdict = Get-FastVerdictAnswer -State 'unjudged' -Kind 'missing'
        (Get-AutoDeployDecision @in).Detail | Should -Match 'digest_unverified'
        $in = Get-FastInput; $in.WayBack = $false
        (Get-AutoDeployDecision @in).Detail | Should -Match 'no_way_back'
        $in = Get-FastInput; $in.RunningSha = $null
        (Get-AutoDeployDecision @in).Reason | Should -Be 'running_unread'
    }
}

Describe 'the -Fast collectors ask deploy.ps1''s own readers and never throw (TheHub #62774)' {
    It 'returns the stored verdict the reader gives' {
        function Get-DeployVerdict {
            param([string]$Sha, [double]$NowEpoch = 0)
            return [pscustomobject]@{ State = 'clean'; Kind = 'green'; Detail = "read for $Sha $NowEpoch"; Build = 'promote #1' }
        }
        $v = Get-AutoDeployFastVerdict -Sha $script:H
        $v.State | Should -Be 'clean'
        $v.Detail | Should -Match ([regex]::Escape($script:H))
    }
    It 'is unasked, never a throw, when the reader fails or answers nothing' {
        function Get-DeployVerdict { param([string]$Sha) throw "Concourse is down for $Sha" }
        $v = Get-AutoDeployFastVerdict -Sha $script:H
        $v.State | Should -Be 'unasked'
        $v.Detail | Should -Match 'Concourse is down'
        function Get-DeployVerdict { param([string]$Sha) if ($Sha) { return $null } }
        (Get-AutoDeployFastVerdict -Sha $script:H).State | Should -Be 'unasked'
    }
    It 'reads the way back as deploy.ps1 -Fast does: both running image ids, or none' {
        function Get-SwitchBackImage { return [pscustomobject]@{ Backend = 'sha256:' + ('a' * 64); Frontend = 'sha256:' + ('b' * 64) } }
        Get-AutoDeployWayBack | Should -BeTrue
        function Get-SwitchBackImage { return $null }
        Get-AutoDeployWayBack | Should -BeFalse
        function Get-SwitchBackImage { throw 'docker is down' }
        Get-AutoDeployWayBack | Should -BeFalse
    }
}

Describe 'the watcher asks -Fast''s questions before it decides, and logs the answers (TheHub #62774)' {
    BeforeAll {
        $script:WatchPs1Ready = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw
    }
    It 'loads deploy.ps1 -Fast''s own readers' {
        $script:WatchPs1Ready | Should -Match "\. \(Join-Path \`$here 'DeployVerdict\.ps1'\)"
        $script:WatchPs1Ready | Should -Match "\. \(Join-Path \`$here 'DeployWatch\.ps1'\)"
    }
    It 'asks only about a sha that would replace what runs, and never under -NoFast' {
        $script:WatchPs1Ready | Should -Match 'if \(-not \$NoFast -and \$promote\.Sha -and \$running -and -not \(Test-ShaMatch \$promote\.Sha \$running\)\)'
        $script:WatchPs1Ready | Should -Match '\$fastVerdict = Get-AutoDeployFastVerdict -Sha \$promote\.Sha'
        $script:WatchPs1Ready | Should -Match '\$wayBack = Get-AutoDeployWayBack'
    }
    It 'hands the answers to the decision, which comes before deploy.ps1 runs' {
        $script:WatchPs1Ready | Should -Match '-Fast \(-not \$NoFast\) -FastVerdict \$fastVerdict -WayBack \$wayBack'
        $ask = $script:WatchPs1Ready.IndexOf('Get-AutoDeployFastVerdict -Sha')
        $decide = $script:WatchPs1Ready.IndexOf('$decision = Get-AutoDeployDecision')
        $run = $script:WatchPs1Ready.IndexOf('Invoke-DeployScript -Tag $sha')
        $ask | Should -BeGreaterThan 0
        $ask | Should -BeLessThan $decide
        $decide | Should -BeLessThan $run
    }
    It 'logs what the readers said beside the decision' {
        $script:WatchPs1Ready | Should -Match 'fast_verdict_state = '
        $script:WatchPs1Ready | Should -Match 'fast_verdict_kind = '
        $script:WatchPs1Ready | Should -Match 'way_back = \$wayBack'
    }
}

Describe 'deploy.ps1 -Fast binds the swap to the verdict and says how it ended in one DEPLOY-RESULT line (TheHub #63054)' {
    BeforeAll {
        $script:DeployPs1R = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\deploy.ps1') -Raw
        $script:WatchPs1R = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw
        $open = [regex]::Match($script:DeployPs1R, 'if \(\$Fast\) \{\r?\nPush-Location \$here')
        $close = $script:DeployPs1R.IndexOf('}  # end of: the fast swap')
        $script:FastBlock = $(if ($open.Success -and $close -gt $open.Index) {
                $script:DeployPs1R.Substring($open.Index, $close - $open.Index) } else { '' })
    }

    It 'compares .Image before smoke' {
        $script:FastBlock | Should -Not -BeNullOrEmpty
        $up = $script:FastBlock.IndexOf('docker compose --env-file $backendEnv up -d')
        $bind = $script:FastBlock.IndexOf('Test-SwapImage -Want')
        $smoke = $script:FastBlock.IndexOf('$smoke = Test-DeploySmoke')
        $bind | Should -BeGreaterThan $up
        $bind | Should -BeLessThan $smoke
        $script:FastBlock | Should -Match 'Invoke-FastSwitchBack -Reason "digest"'
    }

    It 'every throw path in the -Fast block is preceded by Write-DeployResult' {
        # A bare `throw` (the rethrow of a settled switch-back) carries the
        # line its first throw already printed.
        $throws = @([regex]::Matches($script:FastBlock, 'throw\s*[\("]'))
        $throws.Count | Should -BeGreaterOrEqual 3
        $from = 0
        foreach ($t in $throws) {
            $script:FastBlock.Substring($from, $t.Index - $from) | Should -Match 'Write-DeployResult -Outcome' -Because "the throw at offset $($t.Index)"
            $from = $t.Index + $t.Length
        }
        $script:FastBlock | Should -Match 'Write-DeployResult -Outcome "held"'
    }

    It 'prints the line on a pre-move refusal and on any throw nothing else named' {
        $stop = [regex]::Match($script:DeployPs1R, '(?s)function Stop-BeforeMove \{.*?\n\}').Value
        $stop | Should -Match 'Write-DeployResult -Outcome "refused" -Kind \$Kind'
        $stop.IndexOf('Write-DeployResult') | Should -BeLessThan $stop.IndexOf('exit $ExitCode')
        $script:DeployPs1R | Should -Match 'trap \{\s*Write-DeployResult -Outcome "error"'
        $script:DeployPs1R | Should -Match 'Write-Host \("DEPLOY-RESULT "'
    }

    It 'a failed switch-back with healthy new containers is failure, not success_with_warning' {
        # The fake deploy child: what deploy.ps1 -Fast prints when its
        # switch-back failed, and its exit. The stack then reads healthy on
        # the new sha, which before this read as success_with_warning.
        $child = Join-Path $TestDrive 'fake-deploy-63054.ps1'
        Set-Content -LiteralPath $child -Encoding ascii -Value @(
            "Write-Host 'BREACH (smoke): /healthz did not answer'",
            "Write-Host 'DEPLOY-RESULT {`"outcome`":`"switch_back_failed`",`"kind`":`"smoke`",`"switch_back_ok`":false}'",
            'exit 1')
        $log = Join-Path $TestDrive 'fake-deploy-63054.log'
        $pw = (Get-Process -Id $PID).Path
        & $pw -NoProfile -NonInteractive -File $child *> $log
        $code = $LASTEXITCODE
        $code | Should -Be 1
        $lines = @(Get-Content -LiteralPath $log)
        $result = Get-DeployResultLine -Lines $lines
        $result.outcome | Should -Be 'switch_back_failed'
        $o = Get-AutoDeployOutcome -Code $code -PreMoveRefusal (Get-PreMoveRefusal -Code $code -Lines $lines) `
            -DeployResult $result -HealthyOnNew $true -HealthyOnPrevious $false -PreviousKnown $true
        $o.Result | Should -Be 'failed'
        $o.Counted | Should -BeTrue
        $o.Rollback | Should -BeTrue
        $o.Why | Should -Match 'switch_back_failed'
    }

    It 'reads each outcome deploy.ps1 names before it looks at health' {
        $r = { param($o) [pscustomobject]@{ outcome = $o } }
        $held = Get-AutoDeployOutcome -Code 0 -DeployResult (& $r 'held') -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true
        $held.Result | Should -Be 'success'
        $back = Get-AutoDeployOutcome -Code 1 -DeployResult (& $r 'switched_back') -HealthyOnNew $false -HealthyOnPrevious $true -PreviousKnown $true
        $back.Result | Should -Be 'failed'; $back.Rollback | Should -BeFalse; $back.Counted | Should -BeTrue
        $gone = Get-AutoDeployOutcome -Code 1 -DeployResult (& $r 'superseded') -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true
        $gone.Result | Should -Be 'failed'; $gone.Rollback | Should -BeFalse
        $noTag = Get-AutoDeployOutcome -Code 1 -DeployResult (& $r 'switch_back_failed') -HealthyOnNew $true -HealthyOnPrevious $false -PreviousKnown $false
        $noTag.Result | Should -Be 'failed'; $noTag.Rollback | Should -BeFalse
        $refused = Get-AutoDeployOutcome -Code 1 -PreMoveRefusal 'no_way_back' -DeployResult (& $r 'refused') -HealthyOnNew $false -HealthyOnPrevious $true -PreviousKnown $true
        $refused.Result | Should -Be 'not_attempted'; $refused.Counted | Should -BeFalse
    }

    It 'infers from health only when the line is absent, as before' {
        $o = Get-AutoDeployOutcome -Code 1 -DeployResult $null -HealthyOnNew $true -HealthyOnPrevious $false -PreviousKnown $true
        $o.Result | Should -Be 'success_with_warning'
        $e = Get-AutoDeployOutcome -Code 1 -DeployResult ([pscustomobject]@{ outcome = 'error' }) -HealthyOnNew $true -HealthyOnPrevious $false -PreviousKnown $true
        $e.Result | Should -Be 'success_with_warning'
    }

    It 'reads the last DEPLOY-RESULT line, and nothing from a line that does not parse' {
        (Get-DeployResultLine -Lines @('x', 'DEPLOY-RESULT {"outcome":"held"}')).outcome | Should -Be 'held'
        Get-DeployResultLine -Lines @('DEPLOY-RESULT {not json') | Should -BeNullOrEmpty
        Get-DeployResultLine -Lines @('  see DEPLOY-RESULT {"outcome":"held"} in the docs') | Should -BeNullOrEmpty
        Get-DeployResultLine -Lines @() | Should -BeNullOrEmpty
    }

    It 'the watcher reads the line first, and says so when there is none' {
        $read = $script:WatchPs1R.IndexOf('$deployResult = Get-DeployResultLine -Lines $deployLines')
        $judge = $script:WatchPs1R.IndexOf('$outcome = Get-AutoDeployOutcome')
        $read | Should -BeGreaterThan 0
        $read | Should -BeLessThan $judge
        $script:WatchPs1R | Should -Match '-DeployResult \$deployResult'
        $script:WatchPs1R | Should -Match 'no result line'
    }
}

Describe 'Auto Deploy on the stack-deploy target (TheHub #63477)' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '..\StackDeployClient.ps1')
        $script:WatchPs1S = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\Watch-AutoDeploy.ps1') -Raw
        $script:StackBack = [pscustomobject]@{ Backend = "sha256:$('3' * 64)"; Frontend = "sha256:$('4' * 64)"; BackendHex = ('3' * 64)
            FrontendHex = ('4' * 64); BackendSha = $script:Prev; FrontendSha = $script:Prev }
    }
    It 'does not ask this host''s Vault or Docker VM: nothing runs here' {
        $in = Get-GreenInput; $in.VaultSealed = $null; $in.VmFreeMB = $null; $in.RemoteTarget = $true; $in.FrontendSha = $script:Prev
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Be 'Deploy'
        $d.Checks | Should -Contain 'vault_not_here'
        $d.Checks | Should -Contain 'vm_memory_not_here'
        $local = Get-GreenInput; $local.VaultSealed = $null
        (Get-AutoDeployDecision @local).Reason | Should -Be 'vault_unread'
    }
    It 'refuses -NoFast: only deploy.ps1 -Fast deploys to the stack host' {
        $in = Get-GreenInput; $in.Fast = $false; $in.RemoteTarget = $true
        $d = Get-AutoDeployDecision @in
        $d.Action | Should -Not -Be 'Deploy'
        @($d.Reasons | ForEach-Object { $_.Code }) | Should -Contain 'remote_needs_fast'
    }
    It 'never asks for a -Restore rollback: deploy.ps1 switched back itself, and the rest needs a person' {
        $r = [pscustomobject]@{ outcome = 'switch_back_failed'; target = 'stack-deploy' }
        $o = Get-AutoDeployOutcome -Code 1 -DeployResult $r -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true -RemoteTarget $true
        $o.Result | Should -Be 'failed'
        $o.Counted | Should -BeTrue
        $o.Rollback | Should -BeFalse
        $o.Why | Should -Match 'a person is needed'
        (Get-AutoDeployOutcome -Code 1 -DeployResult $r -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true).Rollback | Should -BeTrue
        $back = Get-AutoDeployOutcome -Code 1 -DeployResult ([pscustomobject]@{ outcome = 'switched_back'; target = 'stack-deploy' }) `
            -HealthyOnNew $false -HealthyOnPrevious $true -PreviousKnown $true -RemoteTarget $true
        $back.Result | Should -Be 'failed'; $back.Rollback | Should -BeFalse
        $held = Get-AutoDeployOutcome -Code 0 -DeployResult ([pscustomobject]@{ outcome = 'held'; target = 'stack-deploy' }) `
            -HealthyOnNew $true -HealthyOnPrevious $false -PreviousKnown $true -RemoteTarget $true
        $held.Result | Should -Be 'success'
        foreach ($k in @('stack_refused', 'stack_busy', 'stack_unreachable', 'target_invalid', 'caller_file')) {
            $n = Get-AutoDeployOutcome -Code 1 -PreMoveRefusal $k -HealthyOnNew $false -HealthyOnPrevious $true -PreviousKnown $true -RemoteTarget $true
            $n.Result | Should -Be 'not_attempted' -Because $k
            $n.Counted | Should -BeFalse -Because $k
        }
    }
    It 'says split_release, never already_running or ready, when the two services run different commits: <Why>' -TestCases @(
        @{ Why = 'the backend is on the promoted one'; Back = 'H'; Front = 'Prev' }
        @{ Why = 'the frontend is on the promoted one'; Back = 'Prev'; Front = 'H' }
        @{ Why = 'neither is'; Back = 'Prev'; Front = 'Newer' }
    ) {
        param($Back, $Front)
        $at = @{ H = $script:H; Prev = $script:Prev; Newer = $script:Newer }
        $in = Get-GreenInput; $in.RemoteTarget = $true; $in.RunningSha = $at[$Back]; $in.FrontendSha = $at[$Front]
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'split_release'
        $d.Execute | Should -BeFalse
        $d.Detail | Should -Match $at[$Back]
        $d.Detail | Should -Match $at[$Front]
        @($d.Reasons | ForEach-Object { $_.Code }) | Should -Not -Contain 'already_running'
        # Counted for the stuck alert: it is not a wait.
        (Step-AutoDeployStreak -Previous ([pscustomobject]@{ Reason = 'split_release'; Count = 5; Alerted = $false }) -Reason $d.Reason).Alert | Should -BeTrue
    }
    It 'does not know what runs without the frontend''s commit, and is already there only when both are' {
        $in = Get-GreenInput; $in.RemoteTarget = $true; $in.RunningSha = $script:H; $in.FrontendSha = $null
        $d = Get-AutoDeployDecision @in
        $d.Reason | Should -Be 'running_unread'
        $d.Detail | Should -Match 'mykronos-frontend'
        $in.FrontendSha = $script:H
        (Get-AutoDeployDecision @in).Reason | Should -Be 'already_running'
    }
    It 'asks nothing about the frontend''s commit on the local target' {
        $in = Get-GreenInput; $in.RunningSha = $script:H; $in.FrontendSha = $script:Prev
        (Get-AutoDeployDecision @in).Reason | Should -Be 'already_running'
        Test-StackOn ([pscustomobject]@{ Backend = 'healthy'; Frontend = 'healthy'; Sha = $script:H }) $script:H | Should -BeTrue
    }
    It 'is on a commit only when both services are; a state without the frontend''s is not' {
        $s = [pscustomobject]@{ Backend = 'healthy'; Frontend = 'healthy'; Sha = $script:H; FrontendSha = $script:H }
        Test-StackOn $s $script:H -RemoteTarget $true | Should -BeTrue
        $s.FrontendSha = $script:Prev
        Test-StackOn $s $script:H -RemoteTarget $true | Should -BeFalse
        Test-StackOn $s $script:Prev -RemoteTarget $true | Should -BeFalse
        Test-StackOn ([pscustomobject]@{ Backend = 'healthy'; Frontend = 'healthy'; Sha = $script:H }) $script:H -RemoteTarget $true | Should -BeFalse
    }
    It 'never calls a split a success, whatever deploy.ps1 said (<Said>, exit <Code>)' -TestCases @(
        @{ Said = $null; Code = 1 }, @{ Said = $null; Code = 0 }, @{ Said = 'error'; Code = 1 }, @{ Said = 'held'; Code = 0 }
        @{ Said = 'switched_back'; Code = 1 }, @{ Said = 'switch_back_failed'; Code = 1 }, @{ Said = 'superseded'; Code = 1 }
    ) {
        param($Said, $Code)
        $line = $(if ($Said) { [pscustomobject]@{ outcome = $Said; target = 'stack-deploy' } } else { $null })
        $split = Get-StackSplit -Backend $script:H -Frontend $script:Prev
        # Healthy on both counts, as a reader of the backend alone would say.
        $o = Get-AutoDeployOutcome -Code $Code -DeployResult $line -Split $split -HealthyOnNew $true -HealthyOnPrevious $true -PreviousKnown $true -RemoteTarget $true
        $o.Result | Should -Be 'failed'
        $o.Reason | Should -Be 'split_release'
        $o.Counted | Should -BeTrue
        $o.Rollback | Should -BeFalse
        $o.Why | Should -Match "backend $script:H, frontend $script:Prev"
    }
    It 'leaves a refusal and a run that is still going as they were, split or not' {
        $split = Get-StackSplit -Backend $script:H -Frontend $script:Prev
        (Get-AutoDeployOutcome -Code 1 -PreMoveRefusal 'stack_busy' -Split $split -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true -RemoteTarget $true).Result | Should -Be 'not_attempted'
        (Get-AutoDeployOutcome -Code 124 -Split $split -HealthyOnNew $false -HealthyOnPrevious $false -PreviousKnown $true -RemoteTarget $true).Result | Should -Be 'timeout'
        Get-StackSplit -Backend $script:H -Frontend $script:H | Should -BeNullOrEmpty
        Get-StackSplit -Backend $script:H -Frontend $null | Should -BeNullOrEmpty
    }
    It 'reads the way back and the rollback supply from the stack host''s status' {
        $t = [pscustomobject]@{ Kind = 'stack-deploy'; Remote = $true }
        Get-AutoDeployWayBack -Target $t -StackWayBack $script:StackBack | Should -BeTrue
        Get-AutoDeployWayBack -Target $t -StackWayBack $null | Should -BeFalse
        $s = Get-AutoDeployStackRollback -StackWayBack $script:StackBack -Running $script:Prev
        $s.Available | Should -BeTrue; $s.Tag | Should -Be $script:Prev
        (Get-AutoDeployStackRollback -StackWayBack $null -Running $script:Prev).Available | Should -BeFalse
        (Get-AutoDeployStackRollback -StackWayBack $null -Running $null).Available | Should -BeNullOrEmpty
    }
    It 'the watcher reads the target first, asks the stack host on it, and the ratchet where production runs' {
        $script:WatchPs1S | Should -Match "\. \(Join-Path \`$here 'StackDeployClient\.ps1'\)"
        $script:WatchPs1S | Should -Match '\$stackTarget = Get-MykronosDeployTarget'
        $script:WatchPs1S | Should -Match '\$stackWayBack = Get-StackDeployWayBack -Target \$stackTarget'
        $script:WatchPs1S | Should -Match '-EnvPath \$callerEnv -PlatformUrl \$stackTarget\.PlatformUrl'
        $script:WatchPs1S | Should -Match '\$callerEnv = Get-StackDeployCallerFile -Target \$stackTarget'
        $script:WatchPs1S | Should -Match '\$ratchet = ConvertTo-UnrecordedRatchet -Answer \$ratchet'
        $script:WatchPs1S | Should -Match '-Mode \$Mode -RemoteTarget \$remote'
        # Two services, each with its own watch, and maybe a way back: longer than here.
        $script:WatchPs1S | Should -Match "ContainsKey\('DeployTimeoutMin'\)\) \{ \`$DeployTimeoutMin = 150 \}"
        $script:WatchPs1S | Should -Match '\$after = \$\(if \(\$remote\) \{ Get-StackDeployStackState -Target \$stackTarget \} else \{ Get-StackState \}\)'
        $script:WatchPs1S | Should -Match "-RemoteTarget \(\`$remote -or \(\`$deployResult -and `"\`$\(\`$deployResult\.target\)`" -eq 'stack-deploy'\)\)"
        $script:WatchPs1S.IndexOf('$stackTarget = Get-MykronosDeployTarget') | Should -BeLessThan $script:WatchPs1S.IndexOf('$promote = Get-PromotedSha')
    }
}
