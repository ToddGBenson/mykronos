# TheHub #63504. The restore drill (Test-MyKronosRestore.ps1) and the sets it
# finds.
#
#   * A set still being written is not a failed set. The 04:00 drill read the
#     03:00 create's set mid-run and failed "newest-set ... did not succeed"
#     on 2026-12-13, 12-19 and 12-20. Such a set is in progress until it is
#     older than the create task's time limit; after that, it never finished.
#   * The drill's own killed run leaves plaintext too: its scratch folder holds
#     the decrypted archives. The next drill removes a stale one.
#
# Each drill runs as its own process against a sandbox and the fake docker.
# Run from the repository root, on Windows with pwsh 7:
#   pwsh -NoProfile -c "Invoke-Pester deploy/backup/tests"

BeforeAll {
    . (Join-Path $PSScriptRoot 'BackupTestHelpers.ps1')

    function Invoke-Drill {
        <# Run the drill on a sandbox; return the result and the check named Name from its report. #>
        param([Parameter(Mandatory)] $Sandbox, [string] $Name = 'newest-set')
        $r = Invoke-BackupScript -Sandbox $Sandbox -Script $script:DrillScript
        $report = Get-ChildItem -LiteralPath $Sandbox.Backups -Recurse -Filter 'drill-*.json' | Select-Object -First 1
        $checks = if ($report) { @((Get-Content -Raw -LiteralPath $report.FullName | ConvertFrom-Json).checks) } else { @() }
        return [pscustomobject]@{
            ExitCode = $r.ExitCode
            Output   = $r.Output
            Checks   = @($checks | Where-Object { $_.name -eq $Name })
        }
    }

    function New-GoodSet {
        param([Parameter(Mandatory)] $Sandbox, [datetime] $Created = (Get-Date).AddHours(-20))
        New-FakeSet -Sandbox $Sandbox -Created $Created -Manifest @{
            schema = 1; success = $true; verdict = 'degraded'; completed_utc = $Created.ToUniversalTime().AddMinutes(40).ToString('o'); components = @()
        }
    }

    function Get-DrillStamp {
        param([Parameter(Mandatory)] [datetime] $At)
        return $At.ToString('yyyyMMdd_HHmmss', [Globalization.CultureInfo]::InvariantCulture)
    }
}

AfterAll {
    Stop-FakeDocker
}

Describe 'the newest set, when the drill finds it unfinished' {
    It 'is in progress, not a failure, when it has no manifest and is younger than the create limit' {
        $sb = New-BackupSandbox -Name 'race-no-manifest'
        $null = New-GoodSet -Sandbox $sb
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddMinutes(-40)
        $d = Invoke-Drill -Sandbox $sb
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'skip'
        $d.Checks[0].detail | Should -Match 'still being written'
    }

    It 'is in progress when its manifest still says pending (the upload is running)' {
        $sb = New-BackupSandbox -Name 'race-pending'
        $null = New-GoodSet -Sandbox $sb
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddMinutes(-70) -Manifest @{ schema = 1; success = $false; verdict = 'pending'; completed_utc = $null; components = @() }
        $d = Invoke-Drill -Sandbox $sb
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'skip'
    }

    It 'fails as never finished once it is older than the create limit' {
        $sb = New-BackupSandbox -Name 'race-abandoned'
        $null = New-GoodSet -Sandbox $sb -Created (Get-Date).AddHours(-31)
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddHours(-7)
        $d = Invoke-Drill -Sandbox $sb
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'fail'
        $d.Checks[0].detail | Should -Match 'never finished'
    }

    It 'names a killed set the next night, even when a newer run has finished since' {
        # 03:00 create killed after the 04:00 drill saw it in progress; the
        # next night's run finished before the next drill. The killed set is
        # now older than the one drilled.
        $sb = New-BackupSandbox -Name 'race-killed-then-good'
        $null = New-GoodSet -Sandbox $sb -Created (Get-Date).AddHours(-49)
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddHours(-25)
        $null = New-GoodSet -Sandbox $sb -Created (Get-Date).AddHours(-1)
        $d = Invoke-Drill -Sandbox $sb -Name 'unfinished-set'
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'fail'
        $d.Checks[0].detail | Should -Match 'never finished'
    }

    It 'still fails when the run finished and recorded a failure' {
        $sb = New-BackupSandbox -Name 'race-failed'
        $null = New-GoodSet -Sandbox $sb
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddMinutes(-30) -Manifest @{ schema = 1; success = $false; verdict = 'failed'; completed_utc = (Get-Date).ToUniversalTime().ToString('o'); components = @() }
        $d = Invoke-Drill -Sandbox $sb
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'fail'
        $d.Checks[0].detail | Should -Match 'did not succeed'
    }
}

Describe 'the drill''s own leftovers' {
    BeforeAll {
        $script:Sb = New-BackupSandbox -Name 'drill-leftovers'
        $oldStamp = Get-DrillStamp -At (Get-Date).AddDays(-1)
        $youngStamp = Get-DrillStamp -At (Get-Date).AddMinutes(-20)
        $script:OldScratch = Join-Path $script:Sb.Backups ".drill-$oldStamp"
        $script:YoungScratch = Join-Path $script:Sb.Backups ".drill-$youngStamp"
        New-PlaintextFile -Path (Join-Path $script:OldScratch 'operational-db.sqlite') -Component 'operational-db'
        New-PlaintextFile -Path (Join-Path $script:YoungScratch 'operational-db.sqlite') -Component 'operational-db'
        New-PlaintextFile -Path (Join-Path $script:Sb.Docker "volumes\mykronos-drill-$oldStamp-lake\x.parquet") -Component 'datalake'
        New-FakeContainer -Sandbox $script:Sb -Id 'vault1220' -Name "mykronos-drill-$oldStamp-vault" -Volume "mykronos-drill-$oldStamp-vault"
        $script:OldStamp = $oldStamp
        $script:Run = Invoke-BackupScript -Sandbox $script:Sb -Script $script:DrillScript
        $script:Log = Get-Content -Raw -LiteralPath (Get-ChildItem -LiteralPath (Join-Path $script:Sb.Backups 'logs') -Filter 'drill-*.log' | Select-Object -First 1).FullName
    }

    It 'removes a scratch folder older than the verify limit, which held a decrypted database' {
        Test-Path -LiteralPath $script:OldScratch | Should -BeFalse
    }

    It 'keeps a young scratch folder: it may belong to a drill that is still running' {
        Test-Path -LiteralPath $script:YoungScratch | Should -BeTrue
    }

    It 'removes a stale drill volume and the drill Vault container' {
        Test-Path -LiteralPath (Join-Path $script:Sb.Docker "volumes\mykronos-drill-$($script:OldStamp)-lake") | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:Sb.Docker 'containers\vault1220.json') | Should -BeFalse
    }

    It 'logs each removal' {
        $script:Log | Should -Match "leftover removed: .*\.drill-$($script:OldStamp)"
        $script:Log | Should -Match "leftover removed: volume mykronos-drill-$($script:OldStamp)-lake"
    }
}

Describe 'Get-BackupSetState' {
    BeforeAll {
        Import-Module $script:ModulePath -Force
        $script:Now = [datetime]'2026-12-21T05:00:00'
        $script:Limit = [timespan]::FromHours(6)
        function Get-State {
            param([datetime] $Created, [bool] $Finished, [bool] $Success)
            Get-BackupSetState -Set ([pscustomobject]@{ Name = 'x'; Created = $Created; Finished = $Finished; Success = $Success }) -CreateLimit $script:Limit -Now $script:Now
        }
    }

    It 'calls a finished, successful set ok' { Get-State -Created $script:Now.AddHours(-2) -Finished $true -Success $true | Should -Be 'ok' }
    It 'calls a finished, unsuccessful set failed' { Get-State -Created $script:Now.AddHours(-2) -Finished $true -Success $false | Should -Be 'failed' }
    It 'calls an unfinished set inside the limit in-progress' { Get-State -Created $script:Now.AddHours(-5.9) -Finished $false -Success $false | Should -Be 'in-progress' }
    It 'calls an unfinished set past the limit abandoned' { Get-State -Created $script:Now.AddHours(-6.1) -Finished $false -Success $false | Should -Be 'abandoned' }
}
