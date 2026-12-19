# TheHub #63477 (G9e). MyKronos's caller of the stack host's deploy tool:
# the target setting, the grammar checked before anything is sent, the
# DEPLOY-RESULT / STACK-STATUS parse with its exit codes, and the release
# (check both, deploy backend then frontend, the compensating switch-back).
# Everything runs against StackDeployStub.ps1, a stand-in for `ssh <alias>`
# that keeps the tool's grammar and output contract; no ssh, no network.
# Run from the repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests"

BeforeAll {
    . (Join-Path $PSScriptRoot '..\StackDeployClient.ps1')
    $script:StackDeployBusyWaitSeconds = 0
    $script:StackDeploySettleWaitSeconds = 0
    $script:StackDeploySettleTries = 3

    $script:Stub = Join-Path $PSScriptRoot 'StackDeployStub.ps1'
    $script:Sha = 'fcdfff150ad0ad8dd16d43be60b70a04982fab3c'
    $script:PrevB = '11c9b4a4bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    $script:PrevF = '22c9b4a4ffffffffffffffffffffffffffffffff'
    $script:NewB = '1' * 64
    $script:NewF = '2' * 64
    $script:OldB = '3' * 64
    $script:OldF = '4' * 64
    $script:Ok = { [pscustomobject]@{ Ok = $true; Detail = 'healthz 200 (stubbed)' } }

    function New-Config([hashtable]$Values) {
        $p = Join-Path $TestDrive ("endpoints-{0}.psd1" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
        $body = ($Values.GetEnumerator() | ForEach-Object { "    $($_.Key) = '$($_.Value)'" }) -join "`n"
        Set-Content -LiteralPath $p -Value "@{`n$body`n}" -Encoding ascii
        return $p
    }

    function New-World {
        # The stack host before a deploy: each service on its previous pair.
        param([hashtable]$Script = @{}, [hashtable]$Change = @{})
        $state = @{
            alias    = 'stack-test'
            services = @{
                'mykronos-backend'  = @{ pinned = $script:OldB; running = $script:OldB; sha = $script:PrevB; health = 'healthy'; busy = $false; last_id = 'x'; last_outcome = 'ok' }
                'mykronos-frontend' = @{ pinned = $script:OldF; running = $script:OldF; sha = $script:PrevF; health = 'healthy'; busy = $false; last_id = 'y'; last_outcome = 'ok' }
            }
            script   = $Script
            calls    = @()
        }
        foreach ($k in $Change.Keys) { foreach ($f in $Change[$k].Keys) { $state.services[$k][$f] = $Change[$k][$f] } }
        $script:StatePath = Join-Path $TestDrive ("stub-{0}.json" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
        $state | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:StatePath -Encoding utf8
        $env:STACK_DEPLOY_STUB_STATE = $script:StatePath
        $cfg = New-Config @{ MykronosDeployTarget = 'stack-deploy'; MykronosStackDeployAlias = 'stack-test'; MykronosStackDeploySsh = $script:Stub }
        return (Get-MykronosDeployTarget -Path $cfg)
    }

    function Get-World { return (Get-Content -LiteralPath $script:StatePath -Raw | ConvertFrom-Json -AsHashtable) }

    function Get-CallCommand {
        # The command string (the last argument) of every call, in order.
        return @((Get-World).calls | ForEach-Object { @($_)[-1] })
    }

    function Get-WayBack([object]$Target) { return (Get-StackDeployWayBack -Target $Target) }

    function Format-Reply([hashtable]$Fields, [string]$Marker = 'DEPLOY-RESULT') {
        $o = [ordered]@{ v = 1; id = 'i'; outcome = 'ok'; svc = 'mykronos-backend'; digest = $script:NewB; sha = $script:Sha; step = $null; kind = $null }
        foreach ($k in $Fields.Keys) { $o[$k] = $Fields[$k] }
        return "$Marker $($o | ConvertTo-Json -Compress)"
    }
}

AfterAll {
    Remove-Item Env:\STACK_DEPLOY_STUB_STATE -ErrorAction SilentlyContinue
}

Describe 'the deploy target is a setting in the operator config file (ADR 3.5)' {
    It 'is local when the file does not exist, as every deploy has run until now' {
        $t = Get-MykronosDeployTarget -Path (Join-Path $TestDrive 'absent.psd1')
        $t.Kind | Should -Be 'local'
        $t.Remote | Should -BeFalse
        $t.PlatformUrl | Should -Be 'http://127.0.0.1:8100'
    }
    It 'is local when the file names no target' {
        (Get-MykronosDeployTarget -Path (New-Config @{ ConcourseUrl = 'http://ci.example.test:8080' })).Kind | Should -Be 'local'
    }
    It 'is the stack host with an ssh alias and the ssh client from the file' {
        $t = Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'stack-deploy'; MykronosStackDeployAlias = 'stack-test'; MykronosStackDeploySsh = $script:Stub })
        $t.Kind | Should -Be 'stack-deploy'
        $t.Remote | Should -BeTrue
        $t.Alias | Should -Be 'stack-test'
        $t.Ssh | Should -Be $script:Stub
    }
    It 'reads health and the ratchet at the public name for the stack host; the local target is unchanged (AC3)' {
        $remote = Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'stack-deploy'; MykronosStackDeployAlias = 'stack-test'; MykronosStackDeploySsh = $script:Stub })
        $remote.Healthz | Should -Be 'https://mykronos.toddbenson.net/healthz'
        $remote.PlatformUrl | Should -Be 'https://mykronos.toddbenson.net'
        $local = Get-MykronosDeployTarget -Path (Join-Path $TestDrive 'absent.psd1')
        $local.Healthz | Should -BeNullOrEmpty
        . (Join-Path $PSScriptRoot '..\DeployWatch.ps1')
        $script:DeployWatchHealthz | Should -Be 'http://127.0.0.1:8100/healthz'
    }
    It 'defaults the ssh client to Windows OpenSSH, and refuses one that does not exist' {
        $script:StackDeployDefaultSsh | Should -Be 'C:\Windows\System32\OpenSSH\ssh.exe'
        { Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'stack-deploy'; MykronosStackDeployAlias = 'stack-test'; MykronosStackDeploySsh = (Join-Path $TestDrive 'no-ssh.exe') }) } |
            Should -Throw '*does not exist*'
    }
    It 'takes the ssh config file that defines the alias, for an account whose profile has none' {
        $sshCfg = Join-Path $TestDrive 'task-ssh-config'
        Set-Content -LiteralPath $sshCfg -Value 'Host stack-test' -Encoding ascii
        $t = Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'stack-deploy'; MykronosStackDeployAlias = 'stack-test'; MykronosStackDeploySsh = $script:Stub; MykronosStackDeploySshConfig = $sshCfg })
        $t.SshConfig | Should -Be $sshCfg
        (Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'stack-deploy'; MykronosStackDeployAlias = 'stack-test'; MykronosStackDeploySsh = $script:Stub })).SshConfig |
            Should -BeNullOrEmpty
        { Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'stack-deploy'; MykronosStackDeployAlias = 'stack-test'; MykronosStackDeploySsh = $script:Stub; MykronosStackDeploySshConfig = '<path to the ssh config>' }) } |
            Should -Throw '*not an ssh config file that exists*'
    }
    It 'refuses a target it does not know rather than reading it as local' {
        { Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'Stack-Deploy' }) } | Should -Throw '*nothing deploys*'
        { Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'remote' }) } | Should -Throw '*nothing deploys*'
    }
    It 'refuses an alias that is not one ssh config alias' -TestCases @(
        @{ Alias = '' }, @{ Alias = 'deploy@stack' }, @{ Alias = '-oProxyCommand=calc' }, @{ Alias = 'two words' }, @{ Alias = 'a;b' }
    ) {
        param($Alias)
        { Get-MykronosDeployTarget -Path (New-Config @{ MykronosDeployTarget = 'stack-deploy'; MykronosStackDeployAlias = $Alias; MykronosStackDeploySsh = $script:Stub }) } |
            Should -Throw '*ssh config alias*'
    }
    It 'refuses a config file it cannot read' {
        $p = Join-Path $TestDrive 'broken.psd1'
        Set-Content -LiteralPath $p -Value '@{ MykronosDeployTarget = ' -Encoding ascii
        { Get-MykronosDeployTarget -Path $p } | Should -Throw '*cannot be read*'
    }
    It 'is never moved by the environment' {
        $env:MYKRONOS_MYKRONOS_DEPLOY_TARGET = 'stack-deploy'
        $env:MYKRONOS_DEPLOY_TARGET = 'stack-deploy'
        try {
            (Get-MykronosDeployTarget -Path (Join-Path $TestDrive 'absent.psd1')).Kind | Should -Be 'local'
        } finally {
            Remove-Item Env:\MYKRONOS_MYKRONOS_DEPLOY_TARGET, Env:\MYKRONOS_DEPLOY_TARGET -ErrorAction SilentlyContinue
        }
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\StackDeployClient.ps1') -Raw) | Should -Not -Match '\$env:MYKRONOS_\w*TARGET'
    }
}

Describe 'the grammar is checked before anything is sent (ADR 2.2)' {
    It 'builds check and deploy with a bare digest and the full sha' {
        New-StackDeployCommand -Verb check -Service mykronos-backend -Digest "sha256:$script:NewB" -Sha $script:Sha |
            Should -BeExactly "check mykronos-backend $script:NewB $script:Sha"
        New-StackDeployCommand -Verb deploy -Service mykronos-frontend -Digest $script:NewF -Sha $script:Sha |
            Should -BeExactly "deploy mykronos-frontend $script:NewF $script:Sha"
        New-StackDeployCommand -Verb status -Service mykronos-backend | Should -BeExactly 'status mykronos-backend'
    }
    It 'never names thehub-backend: key 2 may name mykronos-* only (AC2)' {
        { New-StackDeployCommand -Verb deploy -Service thehub-backend -Digest $script:NewB -Sha $script:Sha } | Should -Throw '*not a service this caller may name*'
        { New-StackDeployCommand -Verb status -Service thehub-backend } | Should -Throw '*not a service this caller may name*'
        $script:StackDeployServices | Should -Be @('mykronos-backend', 'mykronos-frontend')
    }
    It 'sends nothing at all when asked for thehub-backend (AC2: the caller never asks)' {
        $t = New-World
        { Invoke-StackDeploy -Target $t -Verb check -Service thehub-backend -Digest $script:NewB -Sha $script:Sha } | Should -Throw
        @((Get-World).calls).Count | Should -Be 0
    }
    It 'refuses <Why>' -TestCases @(
        @{ Why = 'a rollback verb'; Verb = 'rollback'; Svc = 'mykronos-backend'; D = ('1' * 64); S = ('f' * 40) }
        @{ Why = 'an upper-case verb'; Verb = 'Deploy'; Svc = 'mykronos-backend'; D = ('1' * 64); S = ('f' * 40) }
        @{ Why = 'a short sha'; Verb = 'deploy'; Svc = 'mykronos-backend'; D = ('1' * 64); S = 'fcdfff150ad0' }
        @{ Why = 'an upper-case digest'; Verb = 'deploy'; Svc = 'mykronos-backend'; D = ('A' * 64); S = ('f' * 40) }
        @{ Why = 'a short digest'; Verb = 'check'; Svc = 'mykronos-backend'; D = ('1' * 63); S = ('f' * 40) }
        @{ Why = 'a digest with a space'; Verb = 'check'; Svc = 'mykronos-backend'; D = (('1' * 32) + ' ' + ('1' * 31)); S = ('f' * 40) }
        @{ Why = 'an unknown service'; Verb = 'check'; Svc = 'mykronos-vault'; D = ('1' * 64); S = ('f' * 40) }
        @{ Why = 'a status with a digest'; Verb = 'status'; Svc = 'mykronos-backend'; D = ('1' * 64); S = $null }
    ) {
        param($Verb, $Svc, $D, $S)
        { New-StackDeployCommand -Verb $Verb -Service $Svc -Digest $D -Sha $S } | Should -Throw
    }
    It 'pins BatchMode and the host key, and sends the alias then one command string' {
        $t = New-World
        $null = Invoke-StackDeploy -Target $t -Verb status -Service mykronos-backend
        $call = @(@((Get-World).calls)[0])
        $call | Should -Contain 'BatchMode=yes'
        $call | Should -Contain 'StrictHostKeyChecking=yes'
        $call[-2] | Should -BeExactly 'stack-test'
        $call[-1] | Should -BeExactly 'status mykronos-backend'
        $call | Should -Not -Contain '-F'
    }
    It 'reads the alias from the configured ssh config with -F, before every other argument' {
        $t = New-World
        $sshCfg = Join-Path $TestDrive 'task-ssh-config'
        Set-Content -LiteralPath $sshCfg -Value 'Host stack-test' -Encoding ascii
        $t.SshConfig = $sshCfg
        (Get-StackDeployStatus -Target $t -Service mykronos-frontend).Ok | Should -BeTrue
        $call = @(@((Get-World).calls)[0])
        $call[0] | Should -BeExactly '-F'
        $call[1] | Should -BeExactly $sshCfg
        $call[-2] | Should -BeExactly 'stack-test'
    }
}

Describe 'what comes back is read by the contract (ADR 2.4)' {
    It 'reads <Outcome> with exit <Code>' -TestCases @(
        @{ Outcome = 'ok'; Code = 0; Known = $true }
        @{ Outcome = 'noop'; Code = 0; Known = $true }
        @{ Outcome = 'refused'; Code = 3; Known = $true }
        @{ Outcome = 'rolled_back'; Code = 4; Known = $true }
        @{ Outcome = 'rollback_failed'; Code = 5; Known = $true }
        @{ Outcome = 'busy'; Code = 75; Known = $true }
    ) {
        param($Outcome, $Code, $Known)
        $r = ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode $Code `
            -Lines @('pulling...', (Format-Reply @{ outcome = $Outcome; kind = $(if ($Outcome -eq 'refused') { 'stamp' } else { $null }) }))
        $r.Outcome | Should -Be $Outcome
        $r.Known | Should -Be $Known
        $r.ExitCode | Should -Be $Code
    }
    It 'reads a tool error as unknown for deploy (it may have moved) and unreachable for check' {
        $line = Format-Reply @{ outcome = 'error'; step = 'swap' }
        (ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 1 -Lines @($line)).Outcome | Should -Be 'unknown'
        (ConvertFrom-StackDeployReply -Verb check -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 1 -Lines @($line)).Outcome | Should -Be 'unreachable'
    }
    It 'reads exit 2 as a refusal of bad input, whatever was printed' {
        $r = ConvertFrom-StackDeployReply -Verb check -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 2 -Lines @()
        $r.Outcome | Should -Be 'refused'
        $r.Kind | Should -Be 'bad_input'
    }
    It 'reads ssh''s own exit 255 as a lost session: unknown, unreachable or error by verb' {
        (ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 255 -Lines @()).Outcome | Should -Be 'unknown'
        (ConvertFrom-StackDeployReply -Verb check -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 255 -Lines @()).Outcome | Should -Be 'unreachable'
        (ConvertFrom-StackDeployReply -Verb status -Service mykronos-backend -ExitCode 255 -Lines @()).Outcome | Should -Be 'error'
    }
    It 'fails closed on <Why>' -TestCases @(
        @{ Why = 'no line'; Code = 0; Lines = @('done') }
        @{ Why = 'two lines'; Code = 0; Lines = @('LINE', 'LINE') }
        @{ Why = 'a line that is not JSON'; Code = 0; Lines = @('DEPLOY-RESULT {not json') }
        @{ Why = 'another version'; Code = 0; Lines = @('V2') }
        @{ Why = 'an ok with a refused exit code'; Code = 3; Lines = @('LINE') }
        @{ Why = 'a refused with exit 0'; Code = 0; Lines = @('REFUSED') }
        @{ Why = 'an outcome the tool never prints'; Code = 0; Lines = @('ODD') }
        @{ Why = 'an ok for another digest'; Code = 0; Lines = @('OTHERDIGEST') }
        @{ Why = 'an ok for another sha'; Code = 0; Lines = @('OTHERSHA') }
        @{ Why = 'an ok for another service'; Code = 0; Lines = @('OTHERSVC') }
        @{ Why = 'a STACK-STATUS line in place of the result'; Code = 0; Lines = @('STATUS') }
        @{ Why = 'an indented marker'; Code = 0; Lines = @('INDENTED') }
    ) {
        param($Code, $Lines)
        $map = @{
            LINE        = (Format-Reply @{})
            V2          = (Format-Reply @{ v = 2 })
            REFUSED     = (Format-Reply @{ outcome = 'refused' })
            ODD         = (Format-Reply @{ outcome = 'success' })
            OTHERDIGEST = (Format-Reply @{ digest = ('9' * 64) })
            OTHERSHA    = (Format-Reply @{ sha = ('e' * 40) })
            OTHERSVC    = (Format-Reply @{ svc = 'thehub-backend' })
            STATUS      = (Format-Reply @{} 'STACK-STATUS')
            INDENTED    = ('  ' + (Format-Reply @{}))
        }
        $lines = @($Lines | ForEach-Object { if ($map.ContainsKey($_)) { $map[$_] } else { $_ } })
        $r = ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode $Code -Lines $lines
        $r.Known | Should -BeFalse
        $r.Outcome | Should -Be 'unknown'
    }
    It 'accepts the digest the tool echoes with or without its sha256: prefix' {
        (ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 0 `
            -Lines @(Format-Reply @{ digest = "sha256:$script:NewB" })).Outcome | Should -Be 'ok'
    }
    It 'reads STACK-STATUS into the pin, the running digest, the stamp, health and the last outcome' {
        $t = New-World
        $s = Get-StackDeployStatus -Target $t -Service mykronos-backend
        $s.Ok | Should -BeTrue
        $s.PinnedHex | Should -Be $script:OldB
        $s.RunningHex | Should -Be $script:OldB
        $s.RunningSha | Should -Be $script:PrevB
        $s.Health | Should -Be 'healthy'
        $s.Busy | Should -BeFalse
        $s.LastOutcome | Should -Be 'ok'
        Get-StackDeployRunningSha -Target $t -Service mykronos-frontend | Should -Be $script:PrevF
    }
    It 'never echoes the tool''s line as it came (deploy.ps1''s own DEPLOY-RESULT is the one the watcher reads)' {
        $t = New-World
        $out = & { Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest "sha256:$script:NewB" -FrontendDigest "sha256:$script:NewF" `
                -WayBack (Get-WayBack $t) -Smoke $script:Ok } 6>&1 | Out-String
        $out | Should -Not -Match '(?m)^DEPLOY-RESULT '
        $out | Should -Not -Match '(?m)^STACK-STATUS '
    }
}

Describe 'the way back is the pair each service runs and is pinned to' {
    It 'names both pairs from status' {
        $w = Get-WayBack (New-World)
        $w.Backend | Should -Be "sha256:$script:OldB"
        $w.Frontend | Should -Be "sha256:$script:OldF"
        $w.BackendSha | Should -Be $script:PrevB
        $w.FrontendSha | Should -Be $script:PrevF
    }
    It 'is none on drift (the running digest is not the pin)' {
        Get-WayBack (New-World -Change @{ 'mykronos-frontend' = @{ running = ('5' * 64) } }) | Should -BeNullOrEmpty
    }
    It 'is none when a service reports no stamp' {
        Get-WayBack (New-World -Change @{ 'mykronos-backend' = @{ sha = '' } }) | Should -BeNullOrEmpty
    }
    It 'is none when the host cannot be reached' {
        $t = New-World
        $t.Alias = 'not-the-alias'
        Get-WayBack $t | Should -BeNullOrEmpty
    }
}

Describe 'the release: check both, deploy backend then frontend, switch back on a failure (AC1)' {
    BeforeAll { Mock Start-Sleep { } }

    It 'deploys the backend, then the frontend, by the verdict''s digests and holds' {
        $t = New-World
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest "sha256:$script:NewB" -FrontendDigest "sha256:$script:NewF" -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'held'
        $calls = @(Get-CallCommand | Where-Object { $_ -notlike 'status *' })
        $calls | Should -Be @(
            "check mykronos-backend $script:NewB $script:Sha",
            "check mykronos-frontend $script:NewF $script:Sha",
            "deploy mykronos-backend $script:NewB $script:Sha",
            "deploy mykronos-frontend $script:NewF $script:Sha")
        $w = Get-World
        $w.services['mykronos-backend'].pinned | Should -Be $script:NewB
        $w.services['mykronos-frontend'].pinned | Should -Be $script:NewF
        @($r.Steps).Count | Should -Be 4
    }
    It 'moves nothing when a check refuses (<Svc>)' -TestCases @(@{ Svc = 'mykronos-backend' }, @{ Svc = 'mykronos-frontend' }) {
        param($Svc)
        $t = New-World -Script @{ "check $Svc" = @(@{ outcome = 'refused'; kind = 'not_in_registry' }) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'refused'
        $r.Kind | Should -Be "$Svc`:not_in_registry"
        @(Get-CallCommand | Where-Object { $_ -like 'deploy *' }).Count | Should -Be 0
    }
    It 'moves nothing when the host is busy or cannot be reached at the check' {
        $t = New-World -Script @{ 'check mykronos-backend' = @(@{ outcome = 'busy' }) }
        (Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok).Outcome | Should -Be 'busy'
        $t = New-World
        $w = Get-WayBack $t
        $t.Alias = 'not-the-alias'
        (Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack $w -Smoke $script:Ok).Outcome | Should -Be 'unreachable'
        @(Get-CallCommand | Where-Object { $_ -like 'deploy *' }).Count | Should -Be 0
    }
    It 'is switched_back when the tool rolls the backend back itself, and never touches the frontend' {
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ outcome = 'rolled_back'; step = 'watch' }) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'switched_back'
        $r.SwitchBackOk | Should -BeTrue
        @(Get-CallCommand | Where-Object { $_ -like 'deploy mykronos-frontend *' }).Count | Should -Be 0
    }
    It 'is a pre-move refusal when the backend deploy is refused' {
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ outcome = 'refused'; kind = 'drift' }) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'refused'
        $r.Kind | Should -Be 'backend:drift'
    }
    It 'fails closed when the backend''s own rollback failed' {
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ outcome = 'rollback_failed'; step = 'rollback' }) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'switch_back_failed'
        $r.SwitchBackOk | Should -BeFalse
        @(Get-CallCommand | Where-Object { $_ -like 'deploy mykronos-frontend *' }).Count | Should -Be 0
    }
    It 'puts the backend back on its prior pair when the frontend <How>: switched_back' -TestCases @(
        @{ How = 'is rolled back by the tool'; A = @{ outcome = 'rolled_back'; step = 'watch' } }
        @{ How = 'is refused'; A = @{ outcome = 'refused'; kind = 'stamp' } }
    ) {
        param($A)
        $t = New-World -Script @{ 'deploy mykronos-frontend' = @($A) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'switched_back'
        $r.SwitchBackOk | Should -BeTrue
        @(Get-CallCommand | Where-Object { $_ -like 'deploy *' })[-1] | Should -BeExactly "deploy mykronos-backend $script:OldB $script:PrevB"
        $w = Get-World
        $w.services['mykronos-backend'].pinned | Should -Be $script:OldB
        $w.services['mykronos-backend'].sha | Should -Be $script:PrevB
        $w.services['mykronos-frontend'].pinned | Should -Be $script:OldF
    }
    It 'is switch_back_failed when the frontend''s own rollback failed, after still putting the backend back' {
        $t = New-World -Script @{ 'deploy mykronos-frontend' = @(@{ outcome = 'rollback_failed' }) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'switch_back_failed'
        $r.SwitchBackOk | Should -BeFalse
        (Get-World).services['mykronos-backend'].pinned | Should -Be $script:OldB
    }
    It 'is switch_back_failed when the compensating backend deploy fails' {
        $t = New-World -Script @{
            'deploy mykronos-frontend' = @(@{ outcome = 'rolled_back' })
            'deploy mykronos-backend'  = @(@{ outcome = 'ok' }, @{ outcome = 'refused'; kind = 'not_in_registry' })
        }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'switch_back_failed'
        $r.Detail | Should -Match 'switch-back failed'
    }
    It 'waits out a busy host for the frontend once the backend has moved' {
        $t = New-World -Script @{ 'deploy mykronos-frontend' = @(@{ outcome = 'busy' }, @{ outcome = 'busy' }) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'held'
        @(Get-CallCommand | Where-Object { $_ -like 'deploy mykronos-frontend *' }).Count | Should -Be 3
    }
    It 'reads a dropped frontend session back from status: held when it landed' {
        $t = New-World -Script @{ 'deploy mykronos-frontend' = @(@{ outcome = 'ok'; drop = $true }) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'held'
        Get-CallCommand | Should -Contain 'status mykronos-frontend'
    }
    It 'reads a dropped frontend session back from status: switched_back when it did not land' {
        $t = New-World -Script @{ 'deploy mykronos-frontend' = @(@{ outcome = 'rolled_back'; drop = $true }) }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'switched_back'
        (Get-World).services['mykronos-backend'].pinned | Should -Be $script:OldB
    }
    It 'never reads a dropped session as success while the host still reports a transaction' {
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ outcome = 'ok'; drop = $true }) } -Change @{ 'mykronos-backend' = @{ busy = $true } }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $script:Ok
        $r.Outcome | Should -Be 'switch_back_failed'
        @(Get-CallCommand | Where-Object { $_ -like 'deploy mykronos-frontend *' }).Count | Should -Be 0
    }
    It 'puts the backend back when the health URL fails after it' {
        $t = New-World
        $bad = { [pscustomobject]@{ Ok = $false; Detail = 'HTTP 502' } }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $bad
        $r.Outcome | Should -Be 'switched_back'
        $r.Kind | Should -Be 'smoke'
        @(Get-CallCommand | Where-Object { $_ -like 'deploy mykronos-frontend *' }).Count | Should -Be 0
        (Get-World).services['mykronos-backend'].pinned | Should -Be $script:OldB
    }
    It 'puts both back, frontend first, when the health URL fails after the frontend' {
        $t = New-World
        $script:smokeCalls = 0
        $second = { $script:smokeCalls++; [pscustomobject]@{ Ok = ($script:smokeCalls -lt 2); Detail = "try $script:smokeCalls" } }
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack (Get-WayBack $t) -Smoke $second
        $r.Outcome | Should -Be 'switched_back'
        $deploys = @(Get-CallCommand | Where-Object { $_ -like 'deploy *' })
        $deploys[-2] | Should -BeExactly "deploy mykronos-frontend $script:OldF $script:PrevF"
        $deploys[-1] | Should -BeExactly "deploy mykronos-backend $script:OldB $script:PrevB"
    }
    It 'reads health at the public https name by default (AC3)' {
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200 } }
        $r = Test-StackDeploySmoke
        $r.Ok | Should -BeTrue
        Should -Invoke Invoke-WebRequest -Times 1 -ParameterFilter { $Uri -eq 'https://mykronos.toddbenson.net/healthz' }
    }
}

Describe 'the client names no host, address or key (public repository)' {
    It 'carries no address, user@host or key path' {
        $text = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\StackDeployClient.ps1') -Raw
        $text | Should -Not -Match '\b(10|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+'
        $text | Should -Not -Match '\bid_(ed25519|rsa|ecdsa)'
        $text | Should -Not -Match '\.ssh[\\/]'
        $text | Should -Not -Match '\w@[a-z0-9-]+\.'
    }
}
