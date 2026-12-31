# TheHub #63619. Settle-DeployCreep.ps1: SETTLE asks the recorded question
# about the running commit, deploys nothing and reads the confirmed commit
# back. Each run is its own pwsh over a scratch copy, with Invoke-RestMethod
# and Read-Host replaced; no network, no real token.

BeforeAll {
    $script:Run = '0e9a8886' + '0' * 32
    $script:Old = '11c9b4a4' + 'b' * 32
    $script:Token = 'not-a-real-token-63619'
    function Get-Answer([string]$Confirmed, [string[]]$Codes = @('not_raised'), [hashtable]$More = @{}) {
        $a = @{ deployed_sha = $script:Run; confirmed_sha = $Confirmed; accepted_creep = 0.54; tolerance = 0.5; candidate_score = 316.48
            reasons = @($Codes | ForEach-Object { @{ code = $_; message = "because $_" } }) }
        foreach ($k in $More.Keys) { $a[$k] = $More[$k] }
        return $a
    }
    function Invoke-Settle {
        # Answers in order; a string is a call that throws with that text.
        param([object[]]$Answers, [string]$Cli = '-AccessToken $t', [string]$Says = 'y', [switch]$HeldLock, [switch]$OldBackend)
        $w = Join-Path $TestDrive ([guid]::NewGuid().ToString('N').Substring(0, 8))
        $mk = Join-Path $w 'deploy\mykronos'
        $null = New-Item -ItemType Directory -Force -Path $mk
        foreach ($f in 'Settle-DeployCreep.ps1', 'StackDeployClient.ps1', 'DeployLock.ps1') { Copy-Item (Join-Path $PSScriptRoot "..\$f") $mk }
        Copy-Item (Join-Path $PSScriptRoot '..\..\OperatorEndpoint.ps1') (Join-Path $w 'deploy')
        if ($OldBackend) { foreach ($a in $Answers) { $a.Remove('confirmed_sha') } }
        ConvertTo-Json @($Answers) -Depth 6 | Set-Content "$w\answers.json"
        if ($HeldLock) { $null = New-Item -ItemType Directory "$w\lock" }
        Set-Content "$w\run.ps1" -Value @"
`$env:MYKRONOS_DEPLOY_LOCK_DIR = '$w\lock'; `$env:MYKRONOS_OPERATOR_CONFIG = '$w\none.psd1'; `$env:MYKRONOS_DEPLOY_LOCK_TOKEN = `$null
`$global:Left = [Collections.Queue]::new(@(Get-Content -Raw '$w\answers.json' | ConvertFrom-Json))
function global:Invoke-RestMethod { param(`$Method, `$Uri, `$Headers, `$TimeoutSec)
    Add-Content '$w\asked.txt' "`$Method `$Uri `$(`$Headers.Authorization -ceq 'Bearer $script:Token') lock=`$(Test-Path '$w\lock')"
    `$a = `$global:Left.Dequeue(); if (`$a -is [string]) { throw `$a }; return `$a }
function global:Read-Host { param(`$Prompt, [switch]`$AsSecureString) Add-Content '$w\typed.txt' "`$Prompt|`$AsSecureString"
    if (`$AsSecureString) { return (ConvertTo-SecureString '$script:Token' -AsPlainText -Force) }; return '$Says' }
`$t = ConvertTo-SecureString '$script:Token' -AsPlainText -Force
& '$mk\Settle-DeployCreep.ps1' $Cli
exit `$LASTEXITCODE
"@
        $out = (& (Join-Path $PSHOME 'pwsh.exe') -NoProfile -File "$w\run.ps1" *>&1 | Out-String)
        $read = { param($n) if (Test-Path "$w\$n") { @(Get-Content "$w\$n") } else { @() } }
        return [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out; Asked = @(& $read 'asked.txt'); Typed = @(& $read 'typed.txt'); LockLeft = (Test-Path "$w\lock")
            Ledger = @(& $read 'deploy\mykronos\deploy-risk-log.jsonl' | ForEach-Object { $_ | ConvertFrom-Json }) }
    }
}

Describe 'SETTLE' {
    It 'records the running commit about itself, under the one lock, and reads the confirmed commit back' {
        $r = Invoke-Settle @((Get-Answer $Old @('no_decision')), (Get-Answer $Old), (Get-Answer $Run), (Get-Answer $Run))
        $r.Code | Should -Be 0 -Because $r.Out
        @($r.Asked | ForEach-Object { ($_ -split ' ')[0] }) | Should -Be @('Get', 'Get', 'Post', 'Get')
        $r.Asked[2] | Should -Match "commit=$Run&deployed=$Run True lock=True"
        $r.Out | Should -Match 'Accepted creep 0.54 -> 0.54'
        $r.Out | Should -Match "Confirmed $Old -> $Run"
        $r.Ledger[0].event | Should -Be 'settle'
        $r.Ledger[0].ok | Should -BeTrue
        $r.LockLeft | Should -BeFalse
        "$($r.Out) $($r.Ledger | ConvertTo-Json)" | Should -Not -Match $Token
    }
    It 'takes the token hidden when none is passed' {
        $r = Invoke-Settle @((Get-Answer $Old), (Get-Answer $Old), (Get-Answer $Run), (Get-Answer $Run)) -Cli ''
        $r.Code | Should -Be 0 -Because $r.Out
        $r.Typed[0] | Should -Match 'admin token.*\|True'
        $r.Out | Should -Not -Match $Token
    }
    It 'records nothing when <why>' -ForEach @(
        @{ why = 'the running commit has no decision'; Second = @('no_decision'); Says = 'y'; Say = 'HAS NO RECORDED DECISION' }
        @{ why = 'the gate cannot evaluate'; Second = @('evaluation_failed'); Says = 'y'; Say = 'point 15' }
        @{ why = 'the operator says no'; Second = @('not_raised'); Says = 'n'; Say = 'Not recorded' }
    ) {
        $r = Invoke-Settle @((Get-Answer $Old), (Get-Answer $Old $Second)) -Says $Says
        $r.Code | Should -Be 3
        $r.Out | Should -Match $Say
        $r.Asked | Should -Not -Match '^Post'
        $r.LockLeft | Should -BeFalse
    }
    It 'records nothing over an unread answer' {
        $r = Invoke-Settle @('503 evaluation_timed_out')
        $r.Code | Should -Be 3
        $r.Out | Should -Match 'COULD NOT ASK'
        $r = Invoke-Settle @((Get-Answer $Old), 'timed out')
        $r.Code | Should -Be 3
        $r.Asked | Should -Not -Match '^Post'
    }
    It 'does not call a lost answer settled unless the commit reads back' {
        (Invoke-Settle @((Get-Answer $Old), (Get-Answer $Old), 'timed out', (Get-Answer $Run))).Code | Should -Be 0
        $r = Invoke-Settle @((Get-Answer $Old), (Get-Answer $Old), 'timed out', (Get-Answer $Old))
        $r.Code | Should -Be 4
        $r.Ledger[0].ok | Should -BeFalse
        (Invoke-Settle @((Get-Answer $Old), (Get-Answer $Old), (Get-Answer $Run), 'timed out')).Code | Should -Be 4
    }
    It 'says so when the backend is too old to report the confirmed commit' {
        $r = Invoke-Settle @((Get-Answer $Old), (Get-Answer $Old), (Get-Answer $Run), (Get-Answer $Run)) -OldBackend
        $r.Code | Should -Be 2
        $r.Out | Should -Match 'NOT READ BACK'
    }
    It 'has nothing to do when the running commit is confirmed' {
        $r = Invoke-Settle @((Get-Answer $Run), (Get-Answer $Run))
        $r.Code | Should -Be 0
        $r.Asked | Should -Not -Match '^Post'
    }
    It 'asks nothing while another deploy holds the lock, and leaves that lock' {
        $r = Invoke-Settle @() -HeldLock
        $r.Code | Should -Be 75
        $r.Asked.Count | Should -Be 0
        $r.LockLeft | Should -BeTrue
    }
    It 'only reads with -Check, also while a deploy runs' {
        $r = Invoke-Settle @((Get-Answer $Old), (Get-Answer $Old)) -Cli '-Check -AccessToken $t' -HeldLock
        $r.Code | Should -Be 0 -Because $r.Out
        $r.Out | Should -Match "confirmed commit  $Old"
        $r.Asked | Should -Not -Match '^Post'
        $r.Typed.Count | Should -Be 0
    }
    It 'contacts nothing and asks nothing on a dry run' {
        $r = Invoke-Settle @() -Cli '-DryRun'
        $r.Code | Should -Be 0
        $r.Asked.Count + $r.Typed.Count | Should -Be 0
        $r.LockLeft | Should -BeFalse
    }
    It 'parses in Windows PowerShell 5.1 and is ASCII' {
        $f = (Resolve-Path (Join-Path $PSScriptRoot '..\Settle-DeployCreep.ps1')).Path
        $n = & powershell.exe -NoProfile -Command "`$e = `$null; `$null = [Management.Automation.Language.Parser]::ParseFile('$f', [ref]`$null, [ref]`$e); @(`$e).Count"
        $n | Should -Be 0
        [IO.File]::ReadAllText($f) | Should -Not -Match '[^\x00-\x7F]'
    }
}
