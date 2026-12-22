# TheHub #63504. The restore drill (Test-MyKronosRestore.ps1) and the sets it
# finds.
#
#   * A set still being written is not a failed set. The 04:00 drill read the
#     03:00 create's set mid-run and failed "newest-set ... did not succeed"
#     on 2026-12-13, 12-19 and 12-20. Such a set is in progress while a create
#     run holds the backup root's lock and it is the newest set. An unfinished
#     set nobody is writing never finished, that night, however young it is:
#     a crashed or killed create must not read as one still running.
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
    It 'is in progress, not a failure, when it has no manifest and a create run holds the lock' {
        $sb = New-BackupSandbox -Name 'race-no-manifest'
        $null = New-GoodSet -Sandbox $sb
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddMinutes(-40)
        $lock = Lock-BackupRoot -Sandbox $sb
        try { $d = Invoke-Drill -Sandbox $sb } finally { $lock.Dispose() }
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'skip'
        $d.Checks[0].detail | Should -Match 'still being written'
    }

    It 'is in progress when its manifest still says pending (the upload is running) and a create run holds the lock' {
        $sb = New-BackupSandbox -Name 'race-pending'
        $null = New-GoodSet -Sandbox $sb
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddMinutes(-70) -Manifest @{ schema = 1; success = $false; verdict = 'pending'; completed_utc = $null; components = @() }
        $lock = Lock-BackupRoot -Sandbox $sb
        try { $d = Invoke-Drill -Sandbox $sb } finally { $lock.Dispose() }
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'skip'
    }

    It 'fails as never finished the same night when no run holds the lock, however young the set is' {
        # The review's probe X1 (mykronos #1352): a create that died 40 min
        # ago left its set, a .partial and the .lock file, and nothing holds
        # the lock. That is a dead run, not a slow one.
        $sb = New-BackupSandbox -Name 'race-dead-young'
        $null = New-GoodSet -Sandbox $sb
        $dead = New-FakeSet -Sandbox $sb -Created (Get-Date).AddMinutes(-40)
        Set-Content -LiteralPath (Join-Path $dead 'datalake.tar.gz.hubenc.partial') -Value 'ciphertext of a killed run'
        Set-Content -LiteralPath (Join-Path $sb.Backups '.lock') -Value ''
        $d = Invoke-Drill -Sandbox $sb
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'fail'
        $d.Checks[0].detail | Should -Match 'never finished'
        Test-LockFree -Sandbox $sb | Should -BeTrue -Because 'the drill only looks at the lock; it must not keep it'
    }

    It 'fails as never finished when its manifest still says pending and no run holds the lock' {
        $sb = New-BackupSandbox -Name 'race-dead-pending'
        $null = New-GoodSet -Sandbox $sb
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddMinutes(-70) -Manifest @{ schema = 1; success = $false; verdict = 'pending'; completed_utc = $null; components = @() }
        $d = Invoke-Drill -Sandbox $sb
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'fail'
        $d.Checks[0].detail | Should -Match 'never finished'
        Test-Path -LiteralPath (Join-Path $sb.Backups '.lock') | Should -BeFalse -Because 'looking at the lock must not create one'
    }

    It 'fails as never finished when it is hours old and no run holds the lock' {
        $sb = New-BackupSandbox -Name 'race-abandoned'
        $null = New-GoodSet -Sandbox $sb -Created (Get-Date).AddHours(-31)
        $null = New-FakeSet -Sandbox $sb -Created (Get-Date).AddHours(-7)
        $d = Invoke-Drill -Sandbox $sb
        $d.Checks.Count | Should -Be 1 -Because $d.Output
        $d.Checks[0].status | Should -Be 'fail'
        $d.Checks[0].detail | Should -Match 'never finished'
    }

    It 'is never in progress when it is not the newest set, even while a create run holds the lock' {
        # A run holds the lock for the one set it is writing, the newest. A
        # killed set older than that one is dead, held lock or not.
        $sb = New-BackupSandbox -Name 'race-two-unfinished'
        $null = New-GoodSet -Sandbox $sb -Created (Get-Date).AddHours(-30)
        $dead = New-FakeSet -Sandbox $sb -Created (Get-Date).AddHours(-5)
        $live = New-FakeSet -Sandbox $sb -Created (Get-Date).AddMinutes(-20)
        $lock = Lock-BackupRoot -Sandbox $sb
        try { $d = Invoke-Drill -Sandbox $sb } finally { $lock.Dispose() }
        $d.Checks.Count | Should -Be 2 -Because $d.Output
        $deadCheck = @($d.Checks | Where-Object { $_.detail -like "$(Split-Path -Leaf $dead)*" })
        $liveCheck = @($d.Checks | Where-Object { $_.detail -like "$(Split-Path -Leaf $live)*" })
        $deadCheck.Count | Should -Be 1 -Because $d.Output
        $deadCheck[0].status | Should -Be 'fail'
        $deadCheck[0].detail | Should -Match 'never finished'
        $liveCheck.Count | Should -Be 1 -Because $d.Output
        $liveCheck[0].status | Should -Be 'skip'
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

Describe 'a stale drill volume pinned by the container a killed copy-in left' {
    # The review's probe X2 (mykronos #1352): a drill killed during its
    # `docker cp` leaves the copy-in's `docker create` container, which has
    # no name, holding the volume of restored data. docker refuses to remove
    # a volume in use, and a sweep that removes containers only by name never
    # frees it.
    BeforeAll {
        $script:Pinned = New-BackupSandbox -Name 'drill-pinned'
        $null = New-GoodSet -Sandbox $script:Pinned
        $stamp = Get-DrillStamp -At (Get-Date).AddDays(-1)
        $script:PinnedVolume = "mykronos-drill-$stamp-lake"
        New-PlaintextFile -Path (Join-Path $script:Pinned.Docker "volumes\$($script:PinnedVolume)\.drill-archive") -Component 'datalake'
        New-FakeContainer -Sandbox $script:Pinned -Id 'copyin0001' -Volume $script:PinnedVolume
        $script:PinnedDrill = Invoke-Drill -Sandbox $script:Pinned -Name 'leftovers'
        $script:PinnedLog = Get-Content -Raw -LiteralPath (Get-ChildItem -LiteralPath (Join-Path $script:Pinned.Backups 'logs') -Filter 'drill-*.log' | Select-Object -First 1).FullName
    }

    It 'removes the volume, and the container that held it' {
        Test-Path -LiteralPath (Join-Path $script:Pinned.Docker "volumes\$($script:PinnedVolume)") | Should -BeFalse -Because $script:PinnedLog
        Test-Path -LiteralPath (Join-Path $script:Pinned.Docker 'containers\copyin0001.json') | Should -BeFalse
        Find-Plaintext -Path (Join-Path $script:Pinned.Docker 'volumes') | Should -BeNullOrEmpty
    }

    It 'logs the removal and passes its leftovers check' {
        $script:PinnedLog | Should -Match "leftover removed: volume $($script:PinnedVolume)"
        $script:PinnedLog | Should -Not -Match 'leftover NOT removed'
        $script:PinnedDrill.Checks.Count | Should -Be 1 -Because $script:PinnedDrill.Output
        $script:PinnedDrill.Checks[0].status | Should -Be 'pass'
    }
}

Describe 'Get-BackupSetState' {
    BeforeAll {
        Import-Module $script:ModulePath -Force
        function Get-State {
            param([bool] $Finished, [bool] $Success, [bool] $LockHeld = $false, [bool] $Newest = $true)
            Get-BackupSetState -Set ([pscustomobject]@{ Name = 'x'; Created = [datetime]'2026-12-21T03:00:00'; Finished = $Finished; Success = $Success }) -LockHeld $LockHeld -Newest $Newest
        }
    }

    It 'calls a finished, successful set ok' { Get-State -Finished $true -Success $true | Should -Be 'ok' }
    It 'calls a finished, unsuccessful set failed' { Get-State -Finished $true -Success $false | Should -Be 'failed' }
    It 'calls a finished set ok or failed whatever the lock says' { Get-State -Finished $true -Success $true -LockHeld $true | Should -Be 'ok' }
    It 'calls the newest unfinished set in-progress while a run holds the lock' { Get-State -Finished $false -Success $false -LockHeld $true -Newest $true | Should -Be 'in-progress' }
    It 'calls an unfinished set abandoned when no run holds the lock' { Get-State -Finished $false -Success $false -LockHeld $false -Newest $true | Should -Be 'abandoned' }
    It 'calls an unfinished set that is not the newest abandoned, even while a run holds the lock' { Get-State -Finished $false -Success $false -LockHeld $true -Newest $false | Should -Be 'abandoned' }
}

Describe 'Test-BackupLockHeld' {
    BeforeAll {
        Import-Module $script:ModulePath -Force
    }

    It 'says held while a run holds the lock, and free once it lets go' {
        $sb = New-BackupSandbox -Name 'lock-probe'
        $p = Join-Path $sb.Backups '.lock'
        $lock = Lock-BackupRoot -Sandbox $sb
        try { Test-BackupLockHeld -Path $p | Should -BeTrue } finally { $lock.Dispose() }
        Test-BackupLockHeld -Path $p | Should -BeFalse
        Test-LockFree -Sandbox $sb | Should -BeTrue
    }

    It 'says free, and creates nothing, when there is no lock file' {
        $sb = New-BackupSandbox -Name 'lock-probe-none'
        $p = Join-Path $sb.Backups '.lock'
        Test-BackupLockHeld -Path $p | Should -BeFalse
        Test-Path -LiteralPath $p | Should -BeFalse
    }
}
