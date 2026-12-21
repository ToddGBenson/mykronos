# TheHub #63504. On 2026-12-20 Task Scheduler killed "Mykronos Backup
# (create)" at its 3 h limit while it was copying the datalake archive out
# for encryption. The kill skipped the script's cleanup, and 666 MB of
# unencrypted datalake.tar.gz stayed in the set's .staging folder, and in
# the scratch Docker volume the archive had been written to.
#
# These tests run Backup-MyKronos.ps1 as its own process against a sandbox
# and a fake docker (tests\fake-docker), kill it the way Task Scheduler does
# (TerminateProcess), and look for plaintext on disk. Run from the repository
# root, on Windows with pwsh 7:
#   pwsh -NoProfile -c "Invoke-Pester deploy/backup/tests"

BeforeAll {
    . (Join-Path $PSScriptRoot 'BackupTestHelpers.ps1')

    # A stream that hands out Limit bytes and then fails, as a pipe does when
    # the process on the other end dies mid-write.
    if (-not ('BrokenStream' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
public class BrokenStream : Stream {
    private readonly Stream inner; private readonly long limit; private long given;
    public BrokenStream(Stream inner, long limit) { this.inner = inner; this.limit = limit; }
    public override int Read(byte[] buffer, int offset, int count) {
        if (given >= limit) throw new IOException("the pipe broke");
        int n = inner.Read(buffer, offset, (int)Math.Min(count, limit - given));
        given += n; return n;
    }
    public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => given; set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
    public override void SetLength(long v) => throw new NotSupportedException();
    public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
}
'@
    }
}

AfterAll {
    Stop-FakeDocker
}

Describe 'the premise: a Task Scheduler kill skips a finally block' {
    # Task Scheduler's ExecutionTimeLimit ends the action's process with
    # TerminateProcess: event 329, "terminated ... due to exceeding the time
    # allocated", action return code 2147943691 (0x8007042B,
    # ERROR_PROCESS_ABORTED) on 2026-12-20. Process.Kill() is the same call.
    It 'runs the finally block when the script ends on its own' {
        $done = Join-Path $TestDrive 'normal-finally'
        $p = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-Command', "try { Start-Sleep -Milliseconds 100 } finally { Set-Content -LiteralPath '$done' -Value ran }")
        $p.WaitForExit(60000) | Should -BeTrue
        Test-Path -LiteralPath $done | Should -BeTrue
    }

    It 'does not run the finally block when the process is terminated' {
        $started = Join-Path $TestDrive 'killed-started'
        $done = Join-Path $TestDrive 'killed-finally'
        $p = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-Command', "try { Set-Content -LiteralPath '$started' -Value x; Start-Sleep -Seconds 120 } finally { Set-Content -LiteralPath '$done' -Value ran }")
        Wait-ForPath -Path $started -TimeoutSeconds 60
        $p.Kill()
        $p.WaitForExit(30000) | Should -BeTrue
        Start-Sleep -Seconds 2
        Test-Path -LiteralPath $done | Should -BeFalse -Because 'TerminateProcess gives PowerShell no chance to run cleanup, so cleanup cannot be the only thing between a kill and plaintext on disk'
    }
}

Describe 'a create run killed mid-datalake' {
    BeforeAll {
        $script:Killed = New-BackupSandbox -Name 'killed'
        $run = Start-BackupScript -Sandbox $script:Killed -Script $script:BackupScript -Extra @('-MinFreeGB', '0') -Hang 'datalake'
        try {
            # The fake writes the first 5 MB of the datalake archive and then
            # hangs, as the 12-20 run hung in its copy-out. Kill it there.
            Wait-ForPath -Path (Join-Path $script:Killed.Docker 'hanging') -TimeoutSeconds 180 -Run $run
            Start-Sleep -Seconds 3
            $run.Process.Kill()
            $null = $run.Process.WaitForExit(30000)
        } finally {
            Stop-FakeDocker
        }
        $script:KilledSet = @(Get-ChildItem -LiteralPath $script:Killed.Backups -Directory -Filter 'mykronos_*')
    }

    It 'had started the set and finished the database before it was killed' {
        $script:KilledSet.Count | Should -Be 1
        Test-Path -LiteralPath (Join-Path $script:KilledSet[0].FullName 'operational-db.sqlite.hubenc') | Should -BeTrue
    }

    It 'leaves no plaintext under the backup root' {
        Find-Plaintext -Path $script:Killed.Backups | Should -BeNullOrEmpty
    }

    It 'leaves no plaintext in a Docker volume' {
        Find-Plaintext -Path (Join-Path $script:Killed.Docker 'volumes') | Should -BeNullOrEmpty
    }

    It 'leaves the archive it was writing as a .partial of ciphertext that does not open' {
        $partial = Join-Path $script:KilledSet[0].FullName 'datalake.tar.gz.hubenc.partial'
        Test-Path -LiteralPath $partial | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:KilledSet[0].FullName 'datalake.tar.gz.hubenc') | Should -BeFalse
        Import-Module $script:ModulePath -Force
        { Unprotect-BackupFile -Path $partial -Destination (Join-Path $TestDrive 'killed.out') -Key $script:TestKey } | Should -Throw
        Test-Path -LiteralPath (Join-Path $TestDrive 'killed.out') | Should -BeFalse
    }

    It 'leaves no plaintext in a .staging folder, because it never makes one' {
        @(Get-ChildItem -LiteralPath $script:Killed.Backups -Recurse -Directory -Force -Filter '.staging').Count | Should -Be 0
    }
}

Describe 'the next create run, after a killed one' {
    BeforeAll {
        $script:After = New-BackupSandbox -Name 'after-kill'
        # What the 12-20 kill left, in the shapes it left it in:
        #   the set folder with no manifest and the plaintext archive in .staging;
        #   the scratch volume holding the archive, pinned by the orphan
        #   container the copy-out's `docker create` made (on the real host,
        #   one from 11-27 kept every later run's `volume rm` failing);
        #   a database snapshot in the backend's /tmp.
        $old = New-FakeSet -Sandbox $script:After -Created (Get-Date).AddDays(-1)
        New-PlaintextFile -Path (Join-Path $old '.staging\datalake.tar.gz') -Component 'datalake'
        New-PlaintextFile -Path (Join-Path $script:After.Docker 'volumes\mykronos-backup-stage-datalake\datalake.tar.gz') -Component 'datalake'
        New-FakeContainer -Sandbox $script:After -Id 'orphan1127' -Volume 'mykronos-backup-stage-datalake'
        New-PlaintextFile -Path (Join-Path $script:After.Docker 'backend-tmp\mykronos-backup-mykronos_20261220_033813.db') -Component 'operational-db'
        $script:OldSet = $old

        $script:AfterRun = Invoke-BackupScript -Sandbox $script:After -Script $script:BackupScript -Extra @('-MinFreeGB', '0')
        $script:AfterLog = Get-Content -Raw -LiteralPath (Get-ChildItem -LiteralPath (Join-Path $script:After.Backups 'logs') -Filter 'backup-*.log' | Select-Object -First 1).FullName
    }

    It 'completes its own set (degraded: no upload SAS in the sandbox)' {
        $script:AfterRun.ExitCode | Should -Be 2 -Because $script:AfterRun.Output
    }

    It 'leaves no plaintext anywhere: backup root, volumes, the backend''s /tmp' {
        Find-Plaintext -Path $script:After.Backups, (Join-Path $script:After.Docker 'volumes'), (Join-Path $script:After.Docker 'backend-tmp') |
            Should -BeNullOrEmpty
    }

    It 'removes the killed run''s .staging folder' {
        Test-Path -LiteralPath (Join-Path $script:OldSet '.staging') | Should -BeFalse
    }

    It 'removes the scratch volume and the orphan container that pinned it' {
        Test-Path -LiteralPath (Join-Path $script:After.Docker 'volumes\mykronos-backup-stage-datalake') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:After.Docker 'containers\orphan1127.json') | Should -BeFalse
    }

    It 'logs each removal' {
        $script:AfterLog | Should -Match 'leftover removed: .*\.staging'
        $script:AfterLog | Should -Match 'leftover removed: volume mykronos-backup-stage-datalake'
        $script:AfterLog | Should -Match 'leftover removed: .*/tmp/mykronos-backup-mykronos_20261220_033813\.db'
    }

    It 'records the removals in the new set''s manifest' {
        $set = Get-ChildItem -LiteralPath $script:After.Backups -Directory -Filter 'mykronos_*' | Where-Object { $_.FullName -ne $script:OldSet } | Select-Object -First 1
        $m = Get-Content -Raw -LiteralPath (Join-Path $set.FullName 'manifest.json') | ConvertFrom-Json
        @($m.leftovers_removed).Count | Should -Be 3
        $m.verdict | Should -Be 'degraded'
    }
}

Describe 'the dry run, after a killed one' {
    It 'names the leftovers it would remove and removes nothing' {
        $sb = New-BackupSandbox -Name 'dry-after-kill'
        $old = New-FakeSet -Sandbox $sb -Created (Get-Date).AddDays(-1)
        New-PlaintextFile -Path (Join-Path $old '.staging\datalake.tar.gz') -Component 'datalake'
        New-PlaintextFile -Path (Join-Path $sb.Docker 'volumes\mykronos-backup-stage-datalake\datalake.tar.gz') -Component 'datalake'

        $r = Invoke-BackupScript -Sandbox $sb -Script $script:BackupScript -Extra @('-MinFreeGB', '0', '-DryRun')

        $r.ExitCode | Should -Be 0 -Because $r.Output
        $r.Output | Should -Match 'leftover   : would remove .*\.staging'
        $r.Output | Should -Match 'leftover   : would remove volume mykronos-backup-stage-datalake'
        Test-Path -LiteralPath (Join-Path $old '.staging\datalake.tar.gz') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $sb.Docker 'volumes\mykronos-backup-stage-datalake') | Should -BeTrue
    }
}

Describe 'the streamed encryptor (Protect-BackupStream)' {
    BeforeAll {
        Import-Module $script:ModulePath -Force
    }

    It 'round-trips through Unprotect-BackupFile with the size and digest it saw' {
        $bytes = [byte[]]::new(9MB + 123)
        [Random]::new(63504).NextBytes($bytes)
        $ms = [IO.MemoryStream]::new($bytes)
        $dest = Join-Path $TestDrive 'stream.hubenc'
        $enc = Protect-BackupStream -Stream $ms -Destination $dest -Key $script:TestKey
        $enc.PlaintextBytes | Should -Be $bytes.Length
        $enc.PlaintextSha256 | Should -Be ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant())
        Test-Path -LiteralPath "$dest.partial" | Should -BeFalse
        $out = Join-Path $TestDrive 'stream.out'
        $null = Unprotect-BackupFile -Path $dest -Destination $out -Key $script:TestKey
        [IO.File]::ReadAllBytes($out).Length | Should -Be $bytes.Length
        (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant() | Should -Be $enc.PlaintextSha256
    }

    It 'never names a stream that broke off as the archive, and leaves no plaintext' {
        # 9 MB on offer, and the pipe breaks after 5: past the first 4 MB frame.
        $src = [IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes(("$($script:MarkerText)broken " * 400000)))
        $broken = [BrokenStream]::new($src, 5MB)
        $dest = Join-Path $TestDrive 'broken.hubenc'
        { Protect-BackupStream -Stream $broken -Destination $dest -Key $script:TestKey } | Should -Throw -ExpectedMessage '*the pipe broke*'
        Test-Path -LiteralPath $dest | Should -BeFalse
        Test-Path -LiteralPath "$dest.partial" | Should -BeFalse
        Find-Plaintext -Path $TestDrive | Should -BeNullOrEmpty
    }
}

Describe 'the task time limits' {
    BeforeAll {
        Import-Module $script:ModulePath -Force
    }

    It 'are 6 h for create and 4 h for verify' {
        $l = Get-BackupTaskLimit
        $l.Create | Should -Be ([timespan]::FromHours(6))
        $l.Verify | Should -Be ([timespan]::FromHours(4))
    }

    It 'come from Get-BackupTaskLimit in the registration script, not a literal' {
        $text = Get-Content -Raw -LiteralPath (Join-Path $script:BackupDir 'Register-MyKronosBackupTasks.ps1')
        $text | Should -Match 'Get-BackupTaskLimit'
        $text | Should -Not -Match 'New-TimeSpan -Hours \d'
    }
}
