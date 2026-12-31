# TheHub #63477 (G9e). MyKronos's caller of the stack host's deploy tool:
# the target setting, the grammar checked before anything is sent, the
# DEPLOY-RESULT / STACK-STATUS parse with its exit codes, and the release
# (check both, deploy backend then frontend, the compensating switch-back).
# Everything runs against StackDeployStub.ps1, a stand-in for `ssh <alias>`
# that answers in the tool's real shapes; no ssh, no network. The two example
# lines below are the ones in TheHub's docs/runbooks/stack-deploy.md, so the
# stub and the parser are held to the tool's words, not to each other's.
# Run from the repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests"

BeforeAll {
    . (Join-Path $PSScriptRoot '..\StackDeployClient.ps1')
    $script:StackDeployBusyWaitSeconds = 0
    $script:StackDeploySettleWaitSeconds = 0
    $script:StackDeploySettleTries = 5
    $script:StackDeployStatusWaitSeconds = 0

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
        param([hashtable]$Script = @{}, [hashtable]$Change = @{}, [bool]$Busy = $false, [AllowNull()][object]$InProgress = $null)
        $state = @{
            alias       = 'stack-test'
            services    = @{
                'mykronos-backend'  = @{ pinned = $script:OldB; running = $script:OldB; sha = $script:PrevB; health = 'healthy'
                    last = @{ id = 'x'; verb = 'deploy'; outcome = 'ok'; digest = $script:OldB; sha = $script:PrevB; step = $null; kind = $null; at = '2026-12-29T00:00:00Z' } }
                'mykronos-frontend' = @{ pinned = $script:OldF; running = $script:OldF; sha = $script:PrevF; health = 'healthy'; last = $null }
            }
            busy        = $Busy
            in_progress = $InProgress
            script      = $Script
            calls       = @()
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
        $o = [ordered]@{ v = 1; id = 'i'; outcome = 'ok'; svc = 'mykronos-backend'; digest = $script:NewB; sha = $script:Sha; prior_digest = $script:OldB
            step = $null; kind = $null; migrations_applied = 0; dump = $null
            timings = [ordered]@{ pull_s = 4.1; premigrate_s = $null; swap_s = 6.0; healthy_s = 41.2; watch_s = 885.3 } }
        foreach ($k in $Fields.Keys) { $o[$k] = $Fields[$k] }
        return "$Marker $($o | ConvertTo-Json -Compress)"
    }

    function Format-Layer([string]$Outcome, [string]$Kind, [string]$Layer = 'wrapper') {
        # What the wrapper (or the forced command) prints before the tool runs.
        return ('DEPLOY-RESULT {"v":1,"id":null,"outcome":"' + $Outcome + '","svc":null,"digest":null,"sha":null,"prior_digest":null,"step":"' +
            $Layer + '","kind":"' + $Kind + '","migrations_applied":0,"dump":null,"timings":{}}')
    }

    # STACK-STATUS v1's keys, in the tool's order (its own test pins them).
    $script:StatusKeys = @('v', 'id', 'svc', 'pinned_digest', 'running_digest', 'running_sha', 'running_dirty',
        'health', 'drift', 'busy', 'in_progress', 'last')
    function Format-Status([hashtable]$Fields = @{}, [string[]]$Without = @()) {
        $o = [ordered]@{ v = 1; id = 's1'; svc = 'mykronos-backend'; pinned_digest = $script:OldB; running_digest = $script:OldB
            running_sha = $script:PrevB; running_dirty = $null; health = 'healthy'; drift = $false; busy = $false; in_progress = $null
            last = [ordered]@{ id = 'd1'; verb = 'deploy'; outcome = 'ok'; digest = $script:OldB; sha = $script:PrevB; step = $null; kind = $null; at = '2026-12-29T00:00:00Z' } }
        foreach ($k in $Fields.Keys) { $o[$k] = $Fields[$k] }
        foreach ($k in $Without) { $o.Remove($k) }
        return "STACK-STATUS $($o | ConvertTo-Json -Compress -Depth 4)"
    }
    function Get-StatusOf([string]$Line, [int]$Code = 0) {
        # One status whose answer is exactly this line and exit code.
        return (Get-StackDeployStatus -Target (New-World -Script @{ 'status mykronos-backend' = @(@{ lines = @($Line); exit = $Code }) }) -Service mykronos-backend)
    }
    function Invoke-Release([object]$Target, [object]$WayBack, [scriptblock]$Smoke = $script:Ok) {
        if (-not $WayBack) { $WayBack = Get-WayBack $Target }
        return (Invoke-StackDeployRelease -Target $Target -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack $WayBack -Smoke $Smoke)
    }
    function Get-DeployCall { return @(Get-CallCommand | Where-Object { $_ -like 'deploy *' }) }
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
    It 'reads the tool''s own error <Kind> on a deploy as <Outcome>' -TestCases @(
        @{ Kind = 'log_unwritable'; Step = 'log'; Outcome = 'error'; Known = $true }        # nothing was done
        @{ Kind = 'superseded'; Step = 'watch'; Outcome = 'superseded'; Known = $true }     # someone else's digest runs
        @{ Kind = 'internal'; Step = 'internal'; Outcome = 'unknown'; Known = $false }      # said to be before the swap; status says
    ) {
        param($Kind, $Step, $Outcome, $Known)
        $line = Format-Reply @{ outcome = 'error'; step = $Step; kind = $Kind }
        $r = ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 1 -Lines @($line)
        $r.Outcome | Should -Be $Outcome
        $r.Known | Should -Be $Known
        $r.Kind | Should -Be $Kind
        # A check changes nothing, whatever broke in it.
        (ConvertFrom-StackDeployReply -Verb check -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 1 -Lines @($line)).Outcome | Should -Be 'error'
    }
    It 'reads the <Layer>''s own line, which names no service: <Kind> (exit <Code>) is <Outcome>' -TestCases @(
        @{ Layer = 'wrapper'; Kind = 'busy'; Says = 'busy'; Code = 75; Outcome = 'busy'; Known = $true }
        @{ Layer = 'wrapper'; Kind = 'key_scope'; Says = 'refused'; Code = 3; Outcome = 'refused'; Known = $true }
        @{ Layer = 'ssh'; Kind = 'key_not_forced_in_key_file'; Says = 'refused'; Code = 3; Outcome = 'refused'; Known = $true }
        @{ Layer = 'ssh'; Kind = 'bad_digest'; Says = 'refused'; Code = 2; Outcome = 'refused'; Known = $true }
        @{ Layer = 'wrapper'; Kind = 'no_pin'; Says = 'error'; Code = 1; Outcome = 'error'; Known = $true }
        @{ Layer = 'wrapper'; Kind = 'no_secrets_copy'; Says = 'error'; Code = 1; Outcome = 'error'; Known = $true }
        @{ Layer = 'wrapper'; Kind = 'docker_run_failed'; Says = 'error'; Code = 1; Outcome = 'error'; Known = $true }
        # These two end after the tool may have started: only status knows.
        @{ Layer = 'wrapper'; Kind = 'docker_client_ended'; Says = 'error'; Code = 137; Outcome = 'unknown'; Known = $false }
        @{ Layer = 'wrapper'; Kind = 'wrapper_ended'; Says = 'error'; Code = 1; Outcome = 'unknown'; Known = $false }
    ) {
        param($Layer, $Kind, $Says, $Code, $Outcome, $Known)
        $r = ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode $Code -Lines @(Format-Layer $Says $Kind $Layer)
        $r.Outcome | Should -Be $Outcome
        $r.Known | Should -Be $Known
        $r.Kind | Should -Be $Kind
    }
    It 'reads the tool''s bad_input (exit 2), and does not call an exit 2 with no line a refusal' {
        $line = Format-Reply @{ outcome = 'refused'; step = 'input'; kind = 'bad_input'; svc = $null; digest = $null; sha = $null; prior_digest = $null }
        $r = ConvertFrom-StackDeployReply -Verb check -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 2 -Lines @($line)
        $r.Outcome | Should -Be 'refused'
        $r.Kind | Should -Be 'bad_input'
        # A shell that breaks exits 2 too: "nothing was touched" needs the line.
        (ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 2 -Lines @()).Outcome | Should -Be 'unknown'
    }
    It 'reads ssh''s own exit 255 as a lost session: unknown for a deploy, unreachable for a read' {
        (ConvertFrom-StackDeployReply -Verb deploy -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 255 -Lines @()).Outcome | Should -Be 'unknown'
        (ConvertFrom-StackDeployReply -Verb check -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha -ExitCode 255 -Lines @()).Outcome | Should -Be 'unreachable'
        (ConvertFrom-StackDeployReply -Verb status -Service mykronos-backend -ExitCode 255 -Lines @()).Outcome | Should -Be 'unreachable'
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
        @{ Why = 'an ok that names no service'; Code = 0; Lines = @('NOSVC') }
        @{ Why = 'a line without its kind'; Code = 3; Lines = @('NOKIND') }
        @{ Why = 'a refusal of another digest'; Code = 3; Lines = @('OTHERREFUSED') }
        @{ Why = 'the tool''s line and then the wrapper''s'; Code = 137; Lines = @('LINE', 'ENDED') }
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
            NOSVC       = (Format-Reply @{ svc = $null })
            NOKIND      = ('DEPLOY-RESULT {"v":1,"id":"i","outcome":"refused","svc":"mykronos-backend","digest":null,"sha":null}')
            OTHERREFUSED = (Format-Reply @{ outcome = 'refused'; kind = 'stamp'; digest = ('9' * 64) })
            ENDED       = (Format-Layer 'error' 'docker_client_ended')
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
    It 'reads STACK-STATUS into the pin, the running digest, the stamp, health, drift, the lock and the last call' {
        $t = New-World
        $s = Get-StackDeployStatus -Target $t -Service mykronos-backend
        $s.Ok | Should -BeTrue
        $s.PinnedHex | Should -Be $script:OldB
        $s.RunningHex | Should -Be $script:OldB
        $s.RunningSha | Should -Be $script:PrevB
        $s.Health | Should -Be 'healthy'
        $s.Drift | Should -BeFalse
        $s.Busy | Should -BeFalse
        $s.Last.Verb | Should -Be 'deploy'
        $s.Last.Outcome | Should -Be 'ok'
        $s.Last.Digest | Should -Be $script:OldB
        $s.Last.Sha | Should -Be $script:PrevB
        (Get-StackDeployStatus -Target $t -Service mykronos-frontend).Last | Should -BeNullOrEmpty
        Get-StackDeployRunningSha -Target $t -Service mykronos-frontend | Should -Be $script:PrevF
    }
    It 'the stub speaks the tool''s words: the runbook''s keys in order, a check overwrites last, a wrapper line has no timings' {
        $t = New-World -Script @{ 'check mykronos-frontend' = @(@{ wrapper = 'no_pin' }) }
        $raw = & $t.Ssh -o BatchMode=yes -o StrictHostKeyChecking=yes stack-test 'status mykronos-backend'
        $o = ("$raw" -replace '^STACK-STATUS ', '') | ConvertFrom-Json -AsHashtable
        @($o.Keys) | Should -Be $script:StatusKeys
        @($o['last'].Keys) | Should -Be @('id', 'verb', 'outcome', 'digest', 'sha', 'step', 'kind', 'at')
        $r = Invoke-StackDeploy -Target $t -Verb check -Service mykronos-backend -Digest $script:NewB -Sha $script:Sha
        @($r.Result.PSObject.Properties.Name) | Should -Be @('v', 'id', 'outcome', 'svc', 'digest', 'sha', 'prior_digest', 'step', 'kind', 'migrations_applied', 'dump', 'timings')
        $last = (Get-StackDeployStatus -Target $t -Service mykronos-backend).Last
        $last.Verb | Should -Be 'check'
        $last.Digest | Should -Be $script:NewB
        $w = Invoke-StackDeploy -Target $t -Verb check -Service mykronos-frontend -Digest $script:NewF -Sha $script:Sha
        $w.Kind | Should -Be 'no_pin'
        @($w.Result.timings.PSObject.Properties).Count | Should -Be 0
    }
    It 'reads the runbook''s own STACK-STATUS example' {
        $line = 'STACK-STATUS {"v":1,"id":"20261219T050000Z-3fa9c2","svc":"mykronos-backend","pinned_digest":"' + $script:OldB + '","running_digest":"' + $script:OldB +
            '","running_sha":"' + $script:PrevB + '","running_dirty":"clean","health":"healthy","drift":false,"busy":false,"in_progress":null,"last":{"id":"a","verb":"deploy","outcome":"ok","digest":"' +
            $script:OldB + '","sha":"' + $script:PrevB + '","step":null,"kind":null,"at":"2026-12-19T05:00:00Z"}}'
        $s = Get-StatusOf $line
        $s.Ok | Should -BeTrue
        $s.Last.Outcome | Should -Be 'ok'
    }
    It 'does not read a status that lacks <Key>: a key it was never told is not null' -TestCases @(
        @('v', 'id', 'svc', 'pinned_digest', 'running_digest', 'running_sha', 'running_dirty', 'health', 'drift', 'busy', 'in_progress', 'last') | ForEach-Object { @{ Key = $_ } }
    ) {
        param($Key)
        (Get-StatusOf (Format-Status)).Ok | Should -BeTrue
        $s = Get-StatusOf (Format-Status -Without $Key)
        $s.Ok | Should -BeFalse
        $s.Busy | Should -BeNullOrEmpty
    }
    It 'does not read a status line that names another service' {
        $s = Get-StatusOf (Format-Status @{ svc = 'mykronos-frontend' })
        $s.Ok | Should -BeFalse
        $s.RunningSha | Should -BeNullOrEmpty
        $s.Detail | Should -Match "names 'mykronos-frontend', not mykronos-backend"
    }
    It 'does not read the shape this client was first written for (last_id, last_outcome)' {
        $s = Get-StatusOf ('STACK-STATUS {"v":1,"svc":"mykronos-backend","pinned_digest":"sha256:' + $script:OldB + '","running_digest":"' + $script:OldB +
            '","running_sha":"' + $script:PrevB + '","health":"healthy","busy":false,"last_id":"x","last_outcome":"ok"}')
        $s.Ok | Should -BeFalse
    }
    It 'reads busy from `busy` only: true with in_progress null is busy, false with in_progress left over is not' {
        $s = Get-StatusOf (Format-Status @{ busy = $true; in_progress = $null })
        $s.Ok | Should -BeTrue
        $s.Busy | Should -BeTrue
        $s.InProgress | Should -BeNullOrEmpty
        (Get-StatusOf (Format-Status @{ busy = $false; in_progress = @{ id = 'q'; svc = 'mykronos-backend'; verb = 'deploy'; started = 'x' } })).Busy | Should -BeFalse
    }
    It 'reads a status that failed on the host (busy null, exit 1) as unread, never as idle' {
        $null_ = 'STACK-STATUS {"v":1,"id":"s","svc":"mykronos-backend","pinned_digest":null,"running_digest":null,"running_sha":null,"running_dirty":null,"health":null,"drift":null,"busy":null,"in_progress":null,"last":null}'
        foreach ($code in @(1, 0)) {
            $s = Get-StatusOf $null_ $code
            $s.Ok | Should -BeFalse
            $s.Busy | Should -Be $null
            ($s.Busy -eq $false) | Should -BeFalse
        }
    }
    It 'names the reason when status is answered with a DEPLOY-RESULT line: <Kind>' -TestCases @(
        @{ Kind = 'key_scope'; Says = 'refused'; Code = 3 }
        @{ Kind = 'bad_input'; Says = 'refused'; Code = 2 }
        @{ Kind = 'no_pin'; Says = 'error'; Code = 1 }
    ) {
        param($Kind, $Says, $Code)
        $s = Get-StatusOf (Format-Layer $Says $Kind) $Code
        $s.Ok | Should -BeFalse
        $s.Kind | Should -Be $Kind
        $s.Detail | Should -Match $Kind
        $s.RunningSha | Should -BeNullOrEmpty
        @(Get-CallCommand).Count | Should -Be 1
    }
    It 'asks again when another status holds the wrapper''s one name (75), a bounded number of times' {
        Mock Start-Sleep { }
        $busy = @{ wrapper = 'busy'; outcome = 'busy' }
        $t = New-World -Script @{ 'status mykronos-backend' = @($busy, $busy) }
        $s = Get-StackDeployStatus -Target $t -Service mykronos-backend
        $s.Ok | Should -BeTrue
        $s.Busy | Should -BeFalse
        @(Get-CallCommand).Count | Should -Be 3
        $t = New-World -Script @{ 'status mykronos-backend' = @(1..50 | ForEach-Object { $busy }) }
        $s = Get-StackDeployStatus -Target $t -Service mykronos-backend
        $s.Ok | Should -BeFalse
        $s.Kind | Should -Be 'busy'
        @(Get-CallCommand).Count | Should -BeLessThan 10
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
    It 'is none when the running digest is not the pin, even if the status says there is no drift' {
        $why = @{}
        Get-StackDeployWayBack -Target (New-World -Change @{ 'mykronos-frontend' = @{ running = ('5' * 64); drift = $false } }) -Why $why | Should -BeNullOrEmpty
        $why.Kind | Should -Be 'drift'
    }
    It 'is none while the host runs a call: the pair it would name may be mid-swap' {
        Get-WayBack (New-World -Busy $true) | Should -BeNullOrEmpty
    }
    It 'says why there is none: <Kind>' -TestCases @(
        @{ Kind = 'busy'; World = @{ Busy = $true } }
        @{ Kind = 'drift'; World = @{ Change = @{ 'mykronos-backend' = @{ running = ('5' * 64) } } } }
        @{ Kind = 'no_stamp'; World = @{ Change = @{ 'mykronos-backend' = @{ sha = $null } } } }
        @{ Kind = 'unread'; World = @{ Script = @{ 'status mykronos-backend' = @(@{ failed = $true }) } } }
    ) {
        param($Kind, $World)
        $why = @{}
        Get-StackDeployWayBack -Target (New-World @World) -Why $why | Should -BeNullOrEmpty
        $why.Kind | Should -Be $Kind
        $why.Detail | Should -Not -BeNullOrEmpty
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
    It 'tells -OnCall of every call before it is sent and once it is answered (TheHub #63619)' {
        $t = New-World -Script @{ 'deploy mykronos-frontend' = @(@{ outcome = 'ok'; drop = $true }) }
        $told = New-Object System.Collections.Generic.List[object]
        $back = Get-WayBack $t
        $r = Invoke-StackDeployRelease -Target $t -Sha $script:Sha -BackendDigest $script:NewB -FrontendDigest $script:NewF -WayBack $back -Smoke $script:Ok -OnCall { param($c) $told.Add($c) }
        @($told | ForEach-Object { "$($_.n) $($_.outcome) $([bool]$_.id)" }) | Should -Be @('0 sent False', '0 ok True', '1 sent False', '1 ok True', '2 sent False', '2 ok True', '3 sent False', '3 ok True')
        # What it replaced is the host's word; a lost answer, read back from status, has only its id.
        @($r.Steps | ForEach-Object { "$($_.prior)" }) | Should -Be @($back.BackendHex, $back.FrontendHex, $back.BackendHex, '')
        @($r.Steps)[3].id | Should -Be (Get-World).services['mykronos-frontend'].last.id
        "$($back.Before.'mykronos-backend'.last.id)|$($back.Before.'mykronos-frontend'.last)" | Should -Be 'x|'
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
    It 'never reads a dropped session as success while the host still reports a call, named or not' -TestCases @(
        @{ Progress = $null }
        @{ Progress = @{ id = 'q'; svc = 'mykronos-backend'; verb = 'deploy'; started = '2026-12-30T00:00:00Z' } }
    ) {
        param($Progress)
        $busy = @{ set = @{ busy = $true; in_progress = $Progress } }
        $t = New-World
        $w = Get-WayBack $t
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ drop = $true }); 'status mykronos-backend' = @(1..50 | ForEach-Object { $busy }) }
        $r = Invoke-Release $t $w
        $r.Outcome | Should -Be 'switch_back_failed'
        $r.Kind | Should -Be 'backend:unknown'
        @(Get-DeployCall).Count | Should -Be 1
    }
    It 'waits out a lost deploy''s watch, through reads that fail, and takes its own last as the answer' {
        $t = New-World
        $w = Get-WayBack $t
        $t = New-World -Script @{
            'deploy mykronos-backend' = @(@{ drop = $true })
            'status mykronos-backend' = @(@{ set = @{ busy = $true } }, @{ failed = $true }, @{ exit = 255; lines = @() }, @{ set = @{ busy = $true } })
        }
        $script:StackDeploySettleTries = 6
        try { $r = Invoke-Release $t $w } finally { $script:StackDeploySettleTries = 5 }
        $r.Outcome | Should -Be 'held'
        @(Get-CallCommand | Where-Object { $_ -eq 'status mykronos-backend' }).Count | Should -Be 5
    }
    It 'reads a torn status again instead of deciding on it (the pin was read before the rename)' {
        $t = New-World
        $w = Get-WayBack $t
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ drop = $true }); 'status mykronos-backend' = @(@{ set = @{ pinned_digest = $script:OldB; drift = $true } }) }
        (Invoke-Release $t $w).Outcome | Should -Be 'held'
    }
    It 'is a pre-move refusal when the session dropped before the host ran anything: last is this run''s own check' {
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ unsent = $true }) }
        $r = Invoke-Release $t
        $r.Outcome | Should -Be 'unreachable'
        $r.Kind | Should -Be 'backend:not_started'
        @(Get-DeployCall).Count | Should -Be 1
        # Not on the first idle read: the host may not have started it yet.
        @(Get-CallCommand | Where-Object { $_ -eq 'status mykronos-backend' }).Count | Should -BeGreaterOrEqual 4
    }
    It 'puts the backend back when the frontend''s deploy never started' {
        $t = New-World -Script @{ 'deploy mykronos-frontend' = @(@{ unsent = $true }) }
        $r = Invoke-Release $t
        $r.Outcome | Should -Be 'switched_back'
        (Get-World).services['mykronos-backend'].pinned | Should -Be $script:OldB
    }
    It 'reads a lost refusal as the refusal it was' {
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ outcome = 'refused'; step = 'compose'; kind = 'secrets_absent'; drop = $true }) }
        $r = Invoke-Release $t
        $r.Outcome | Should -Be 'refused'
        $r.Kind | Should -Be 'backend:secrets_absent'
    }
    It 'never takes <Whose> last for this deploy''s, even with the digest it asked for running' -TestCases @(
        @{ Whose = 'a check''s'; Change = @{ verb = 'check' } }
        @{ Whose = 'another digest''s'; Change = @{ digest = ('9' * 64) } }
        @{ Whose = 'another commit''s'; Change = @{ sha = ('e' * 40) } }
    ) {
        param($Change)
        $t = New-World
        $w = Get-WayBack $t
        $last = @{ id = 'z'; verb = 'deploy'; outcome = 'ok'; digest = $script:NewB; sha = $script:Sha; step = $null; kind = $null; at = '2026-12-30T00:00:00Z' }
        foreach ($k in $Change.Keys) { $last[$k] = $Change[$k] }
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ drop = $true }); 'status mykronos-backend' = @(1..9 | ForEach-Object { @{ set = @{ last = $last } } }) }
        $r = Invoke-Release $t $w
        $r.Outcome | Should -Be 'switch_back_failed'
        $r.Kind | Should -Be 'backend:unknown'
        @(Get-DeployCall).Count | Should -Be 1
    }
    It 'does not take a lost deploy''s own <Says> for its end once the service runs something else (<Svc>)' -TestCases @(
        @{ Says = 'ok'; Svc = 'mykronos-backend'; Calls = 1 }
        @{ Says = 'ok'; Svc = 'mykronos-frontend'; Calls = 2 }
        @{ Says = 'rolled_back'; Svc = 'mykronos-backend'; Calls = 1 }
        @{ Says = 'rolled_back'; Svc = 'mykronos-frontend'; Calls = 2 }
    ) {
        param($Says, $Svc, $Calls)
        # `last` is this deploy's and says how it ended; what runs now is not
        # what that end left, so nobody knows where the service is.
        $r = Invoke-Release (New-World -Script @{ "deploy $Svc" = @(@{ outcome = $Says; drop = $true; then_runs = ('8' * 64) }) })
        $r.Outcome | Should -Be 'switch_back_failed'
        $r.Kind | Should -Be "$($Svc.Substring(9)):unknown"
        @(Get-DeployCall).Count | Should -Be $Calls
    }
    It 'says drift, and moves nothing more, when the tool was killed mid-watch (<Svc>)' -TestCases @(@{ Svc = 'mykronos-backend'; Calls = 1 }, @{ Svc = 'mykronos-frontend'; Calls = 2 }) {
        param($Svc, $Calls)
        $t = New-World -Script @{ "deploy $Svc" = @(@{ killed = $true }) }
        $r = Invoke-Release $t
        $r.Outcome | Should -Be 'switch_back_failed'
        $r.SwitchBackOk | Should -BeFalse
        $r.Detail | Should -Match 'drift'
        # The new frontend may be the one that runs: putting the backend back
        # would be a guess, and a mixed pair if it is wrong.
        @(Get-DeployCall).Count | Should -Be $Calls
    }
    It 'is superseded when someone else''s digest runs mid-watch, and deploys nothing after it (<Svc>)' -TestCases @(@{ Svc = 'mykronos-backend'; Calls = 1 }, @{ Svc = 'mykronos-frontend'; Calls = 2 }) {
        param($Svc, $Calls)
        foreach ($drop in @($false, $true)) {
            $t = New-World -Script @{ "deploy $Svc" = @(@{ outcome = 'error'; step = 'watch'; kind = 'superseded'; superseded_by = ('8' * 64); drop = $drop }) }
            $r = Invoke-Release $t
            $r.Outcome | Should -Be 'superseded'
            @(Get-DeployCall).Count | Should -Be $Calls
        }
    }
    It 'is a pre-move refusal when the wrapper cannot start the tool for the backend, and a switch-back for the frontend' {
        $t = New-World -Script @{ 'deploy mykronos-backend' = @(@{ wrapper = 'no_secrets_copy' }) }
        $r = Invoke-Release $t
        $r.Outcome | Should -Be 'unreachable'
        $r.Kind | Should -Be 'backend:no_secrets_copy'
        $t = New-World -Script @{ 'deploy mykronos-frontend' = @(@{ wrapper = 'no_secrets_copy' }) }
        $r = Invoke-Release $t
        $r.Outcome | Should -Be 'switched_back'
        $r.Kind | Should -Be 'frontend:no_secrets_copy'
        (Get-World).services['mykronos-backend'].pinned | Should -Be $script:OldB
    }
    It 'reads the wrapper''s busy as busy: before anything moved a refusal, after it a wait' {
        $busy = @{ wrapper = 'busy'; outcome = 'busy' }
        (Invoke-Release (New-World -Script @{ 'check mykronos-backend' = @($busy) })).Outcome | Should -Be 'busy'
        $r = Invoke-Release (New-World -Script @{ 'deploy mykronos-frontend' = @($busy, $busy) })
        $r.Outcome | Should -Be 'held'
        @(Get-CallCommand | Where-Object { $_ -like 'deploy mykronos-frontend *' }).Count | Should -Be 3
    }
    It 'moves nothing when the host''s own way back is not the one read before the check' {
        $t = New-World
        $w = Get-WayBack $t
        $t = New-World -Change @{ 'mykronos-frontend' = @{ pinned = ('6' * 64); running = ('6' * 64) } }
        $r = Invoke-Release $t $w
        $r.Outcome | Should -Be 'refused'
        $r.Kind | Should -Be 'mykronos-frontend:way_back_moved'
        @(Get-DeployCall).Count | Should -Be 0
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
    It 'takes 200 and nothing else for healthy: <Code> is not' -TestCases @(@{ Code = 204 }, @{ Code = 206 }, @{ Code = 302 }) {
        param($Code)
        $script:AnswersWith = $Code
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = $script:AnswersWith } }
        $r = Test-StackDeploySmoke
        $r.Ok | Should -BeFalse
        $r.Detail | Should -Match "HTTP $Code"
    }
}

Describe 'the state a finished deploy is judged by (the watcher)' {
    It 'is each service''s health and its own commit when the host is idle on its pins' {
        $s = Get-StackDeployStackState -Target (New-World)
        $s.Backend | Should -Be 'healthy'
        $s.Frontend | Should -Be 'healthy'
        $s.Sha | Should -Be $script:PrevB
        $s.FrontendSha | Should -Be $script:PrevF
    }
    It 'has no commit for a service that names none' {
        $s = Get-StackDeployStackState -Target (New-World -Change @{ 'mykronos-frontend' = @{ sha = $null } })
        $s.Sha | Should -Be $script:PrevB
        $s.FrontendSha | Should -BeNullOrEmpty
    }
    It 'is not healthy while the host still runs a call, or runs what is not pinned: <Why>' -TestCases @(
        @{ Why = 'busy'; World = @{ Busy = $true } }
        @{ Why = 'drift'; World = @{ Change = @{ 'mykronos-backend' = @{ running = ('5' * 64) }; 'mykronos-frontend' = @{ running = ('5' * 64) } } } }
        @{ Why = 'unread'; World = @{ Script = @{ 'status mykronos-backend' = @(@{ failed = $true }); 'status mykronos-frontend' = @(@{ failed = $true }) } } }
    ) {
        param($Why, $World)
        # A new sha that is still being watched is healthy and may yet be
        # rolled back: it must not read as a finished deploy.
        $s = Get-StackDeployStackState -Target (New-World @World)
        $s.Backend | Should -Be $Why
        $s.Frontend | Should -Be $Why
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
