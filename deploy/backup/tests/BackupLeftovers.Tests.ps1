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

    It 'runs every container with --log-driver none, so no archive reaches a container log' {
        # A container's stdout is the archive; any other log driver writes it,
        # in the clear, to a log file on the Docker host (review S3a).
        $runs = @(Get-Content -LiteralPath (Join-Path $script:After.Docker 'calls.log') | Where-Object { $_ -match '^run ' })
        $runs.Count | Should -Be 3
        @($runs | Where-Object { $_ -notmatch '(^| )--log-driver none( |$)' }) | Should -BeNullOrEmpty
    }
}

Describe 'a leftover the next create run cannot remove' {
    # Review S3b: plaintext an earlier run left that this run cannot remove
    # fails this run, even though its own set is complete.
    BeforeAll {
        $script:Stuck = New-BackupSandbox -Name 'stuck-leftover'
        $script:StuckOld = New-FakeSet -Sandbox $script:Stuck -Created (Get-Date).AddDays(-1)
        $file = Join-Path $script:StuckOld '.staging\datalake.tar.gz'
        New-PlaintextFile -Path $file -Component 'datalake'
        # Held open with no sharing, so Remove-Item cannot delete it.
        $hold = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try { $script:StuckRun = Invoke-BackupScript -Sandbox $script:Stuck -Script $script:BackupScript -Extra @('-MinFreeGB', '0') } finally { $hold.Dispose() }
        $set = Get-CreatedSet -Sandbox $script:Stuck -Except $script:StuckOld | Select-Object -First 1
        $script:StuckManifest = Get-Content -Raw -LiteralPath (Join-Path $set.FullName 'manifest.json') | ConvertFrom-Json
    }

    It 'exits 1' {
        $script:StuckRun.ExitCode | Should -Be 1 -Because $script:StuckRun.Output
    }

    It 'says so in the log and the manifest, and still writes its own four components' {
        $script:StuckRun.Output | Should -Match 'leftover NOT removed: .*\.staging'
        $script:StuckManifest.verdict | Should -Be 'failed'
        @($script:StuckManifest.errors | Where-Object { $_ -like 'leftover plaintext could not be removed:*' }).Count | Should -Be 1
        @($script:StuckManifest.components | Where-Object { $_.status -eq 'ok' }).Count | Should -Be 4
    }
}

Describe 'a create run killed in the database stage' {
    # Review S3c: the first stage, the one whose plaintext lived in the
    # backend's /tmp and, before #63504, in <set>\.staging.
    BeforeAll {
        $script:DbKilled = New-BackupSandbox -Name 'killed-db'
        $run = Start-BackupScript -Sandbox $script:DbKilled -Script $script:BackupScript -Extra @('-MinFreeGB', '0') -Hang 'operational-db'
        try {
            Wait-ForPath -Path (Join-Path $script:DbKilled.Docker 'hanging') -TimeoutSeconds 180 -Run $run
            Start-Sleep -Seconds 3
            $run.Process.Kill()
            $null = $run.Process.WaitForExit(30000)
        } finally {
            Stop-FakeDocker
        }
        $script:DbKilledSet = @(Get-CreatedSet -Sandbox $script:DbKilled)
    }

    It 'leaves one thing in its set: the database archive as a .partial' {
        $script:DbKilledSet.Count | Should -Be 1
        $names = @(Get-ChildItem -LiteralPath $script:DbKilledSet[0].FullName -Force | ForEach-Object { $_.Name })
        $names.Count | Should -Be 1 -Because ($names -join ', ')
        $names[0] | Should -Be 'operational-db.sqlite.hubenc.partial'
    }

    It 'leaves a .partial that does not open' {
        Import-Module $script:ModulePath -Force
        $out = Join-Path $TestDrive 'killed-db.out'
        { Unprotect-BackupFile -Path (Join-Path $script:DbKilledSet[0].FullName 'operational-db.sqlite.hubenc.partial') -Destination $out -Key $script:TestKey } | Should -Throw
        Test-Path -LiteralPath $out | Should -BeFalse
    }

    It 'leaves no plaintext: backup root, volumes, the backend''s /tmp' {
        Find-Plaintext -Path $script:DbKilled.Backups, (Join-Path $script:DbKilled.Docker 'volumes'), (Join-Path $script:DbKilled.Docker 'backend-tmp') |
            Should -BeNullOrEmpty
    }

    It 'leaves the lock free for the next run' {
        Test-LockFree -Sandbox $script:DbKilled | Should -BeTrue
    }
}

Describe 'the create''s lock' {
    # Review B1: the drill now looks at the lock to tell a running create from
    # a dead one, and looking means opening the file for an instant. A create
    # that starts in that instant must wait it out, not refuse.
    It 'waits out a lock held for a moment, as a drill''s look holds it, and then runs' {
        $sb = New-BackupSandbox -Name 'lock-brief'
        $calls = Join-Path $sb.Docker 'calls.log'
        $logs = Join-Path $sb.Backups 'logs'
        $lock = Lock-BackupRoot -Sandbox $sb
        try {
            $run = Start-BackupScript -Sandbox $sb -Script $script:BackupScript -Extra @('-MinFreeGB', '0')
            # Held until the run says it found the lock held and is waiting:
            # the hold must overlap its attempt, whatever the host's speed.
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not (Get-ChildItem -LiteralPath $logs -Filter 'backup-*.log' -ErrorAction SilentlyContinue | Select-String -Pattern 'waiting for it' -Quiet)) {
                if ($run.Process.HasExited) { throw "the run exited ($($run.Process.ExitCode)) instead of waiting for the lock: $($run.Out.GetAwaiter().GetResult())" }
                if ($sw.Elapsed.TotalSeconds -gt 180) { throw 'the run never reached the lock' }
                Start-Sleep -Milliseconds 100
            }
            Start-Sleep -Seconds 1
            @(Get-CreatedSet -Sandbox $sb).Count | Should -Be 0 -Because 'nothing is written before the lock'
            @(Get-Content -LiteralPath $calls | Where-Object { $_ -like 'volume ls*' }).Count | Should -Be 0 -Because 'the sweep runs only with the lock'
        } finally {
            $lock.Dispose()
        }
        try { $r = Wait-BackupScript -Run $run } finally { Stop-FakeDocker }
        $r.ExitCode | Should -Be 2 -Because $r.Output
        $r.Output | Should -Not -Match 'REFUSING TO RUN'
        @(Get-CreatedSet -Sandbox $sb).Count | Should -Be 1
    }

    It 'still refuses while another run holds the lock throughout' {
        $sb = New-BackupSandbox -Name 'lock-held'
        $lock = Lock-BackupRoot -Sandbox $sb
        try { $r = Invoke-BackupScript -Sandbox $sb -Script $script:BackupScript -Extra @('-MinFreeGB', '0') } finally { $lock.Dispose() }
        $r.ExitCode | Should -Be 1 -Because $r.Output
        $r.Output | Should -Match 'REFUSING TO RUN - another backup run holds the lock'
        @(Get-CreatedSet -Sandbox $sb).Count | Should -Be 0
    }
}

Describe 'the end-to-end check on each stream' {
    # Review S2: each container reports its own byte count and SHA-256 of what
    # it wrote to stdout, and the host compares them with what the encryptor
    # received. The fake reports another digest for two components.
    BeforeAll {
        $script:Corrupt = New-BackupSandbox -Name 'corrupt-stream'
        $script:CorruptRun = Invoke-BackupScript -Sandbox $script:Corrupt -Script $script:BackupScript -Extra @('-MinFreeGB', '0') -Environment @{ FAKE_DOCKER_CORRUPT = 'minio,operational-db' }
        $script:CorruptSet = Get-CreatedSet -Sandbox $script:Corrupt | Select-Object -First 1
        $script:CorruptManifest = Get-Content -Raw -LiteralPath (Join-Path $script:CorruptSet.FullName 'manifest.json') | ConvertFrom-Json
    }

    It 'fails the run' {
        $script:CorruptRun.ExitCode | Should -Be 1 -Because $script:CorruptRun.Output
        $script:CorruptManifest.verdict | Should -Be 'failed'
    }

    It 'fails each component whose container wrote other bytes than the encryptor received' {
        foreach ($name in 'minio', 'operational-db') {
            $c = @($script:CorruptManifest.components | Where-Object { $_.name -eq $name })[0]
            $c.status | Should -Be 'failed' -Because $name
            $c.error | Should -Match 'SHA-256' -Because $name
        }
    }

    It 'keeps no archive of them, finished or partial' {
        foreach ($f in 'minio.tar.gz.hubenc', 'operational-db.sqlite.hubenc') {
            Test-Path -LiteralPath (Join-Path $script:CorruptSet.FullName $f) | Should -BeFalse -Because $f
            Test-Path -LiteralPath (Join-Path $script:CorruptSet.FullName "$f.partial") | Should -BeFalse -Because "$f.partial"
        }
    }

    It 'passes the components whose bytes match' {
        foreach ($name in 'datalake', 'vault-storage') {
            $c = @($script:CorruptManifest.components | Where-Object { $_.name -eq $name })[0]
            $c.status | Should -Be 'ok' -Because $name
        }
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

    It 'never names the stream of a producer that died (exit 7 after 3 MB) as the archive: it stays a .partial that does not open' {
        # Review S1 (probe E): the stream ended early but cleanly, so the
        # encryptor finished it. Until the caller has read the exit code, a
        # kill must not find a valid-looking short archive under its final
        # name.
        $dir = Join-Path $TestDrive 'died'
        $null = New-Item -ItemType Directory -Force -Path $dir
        $producer = '$o = [Console]::OpenStandardOutput(); $b = [Text.Encoding]::ASCII.GetBytes(("PLAINTEXT-63504-died " * 160000).Substring(0, 3MB)); $o.Write($b, 0, $b.Length); $o.Flush(); exit 7'
        $dest = Join-Path $dir 'died.tar.gz.hubenc'
        $r = Protect-CommandOutput -FilePath (Get-Process -Id $PID).Path -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $producer) -Destination $dest -Key $script:TestKey
        $r.ExitCode | Should -Be 7
        $r.Encrypted.PlaintextBytes | Should -Be 3MB
        Test-Path -LiteralPath $dest | Should -BeFalse -Because 'only the caller, once it has accepted the exit code, names the archive'
        Test-Path -LiteralPath "$dest.partial" | Should -BeTrue
        $out = Join-Path $dir 'died.out'
        { Unprotect-BackupFile -Path "$dest.partial" -Destination $out -Key $script:TestKey } | Should -Throw
        Test-Path -LiteralPath $out | Should -BeFalse
        Find-Plaintext -Path $dir | Should -BeNullOrEmpty
    }

    It 'names the archive only when the caller completes it, and it then opens with the digest the producer streamed' {
        $dir = Join-Path $TestDrive 'completed'
        $null = New-Item -ItemType Directory -Force -Path $dir
        $producer = '$o = [Console]::OpenStandardOutput(); $b = [byte[]]::new(3MB + 17); [Random]::new(63504).NextBytes($b); $o.Write($b, 0, $b.Length); $o.Flush(); exit 0'
        $dest = Join-Path $dir 'done.tar.gz.hubenc'
        $r = Protect-CommandOutput -FilePath (Get-Process -Id $PID).Path -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $producer) -Destination $dest -Key $script:TestKey
        $r.ExitCode | Should -Be 0
        Test-Path -LiteralPath $dest | Should -BeFalse
        $done = Complete-BackupStream -Encrypted $r.Encrypted -Key $script:TestKey
        $done.Path | Should -Be $dest
        Test-Path -LiteralPath $dest | Should -BeTrue
        Test-Path -LiteralPath "$dest.partial" | Should -BeFalse
        $out = Join-Path $dir 'done.out'
        $u = Unprotect-BackupFile -Path $dest -Destination $out -Key $script:TestKey
        $u.PlaintextBytes | Should -Be (3MB + 17)
        $u.PlaintextSha256 | Should -Be $r.Encrypted.PlaintextSha256
        Remove-Item -LiteralPath $out -Force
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
