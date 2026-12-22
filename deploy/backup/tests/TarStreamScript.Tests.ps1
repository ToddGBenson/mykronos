# TheHub #63504, review N1. The tar container's script (Get-TarStreamScript)
# hands tar's stdout to tee, which feeds sha256sum and wc through two fifos.
# If tee or sha256sum is missing from the image, the readers wait for ever to
# open their fifos and the container hangs at `wait`, until Task Scheduler
# kills the create at its limit. The script must stop at once instead, with a
# RESULT line the create reports as "stopped before tar ran".
#
# These run the script's exact text under a real POSIX sh (Git for Windows'
# sh.exe), with PATH holding only wrappers for the tools the test lets it
# have. Only /tmp/ and the source path are changed, so nothing is shared with
# another run. Skipped when there is no such sh on the host.
#   pwsh -NoProfile -c "Invoke-Pester deploy/backup/tests/TarStreamScript.Tests.ps1"

BeforeDiscovery {
    $script:PosixSh = @(
        (Join-Path $env:ProgramFiles 'Git\usr\bin\sh.exe'),
        (Join-Path $env:ProgramFiles 'Git\bin\sh.exe')
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'BackupTestHelpers.ps1')
    Import-Module $script:ModulePath -Force
    $script:Sh = @(
        (Join-Path $env:ProgramFiles 'Git\usr\bin\sh.exe'),
        (Join-Path $env:ProgramFiles 'Git\bin\sh.exe')
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

    function ConvertTo-PosixPath {
        param([string] $Path)
        $full = [IO.Path]::GetFullPath($Path)
        return '/' + $full.Substring(0, 1).ToLowerInvariant() + $full.Substring(2).Replace('\', '/')
    }

    function Invoke-TarScript {
        <#
        Run Get-TarStreamScript's text under sh -s, with PATH holding a
        wrapper for each tool in Tools and nothing else. Returns the exit
        code, stderr lines, stdout byte count and SHA-256, and whether it
        hung (killed after TimeoutSeconds).
        #>
        param([string[]] $Tools, [string] $Tag, [int] $TimeoutSeconds = 30)
        $root = Join-Path $TestDrive $Tag
        $bin = Join-Path $root 'bin'
        $tmp = Join-Path $root 'tmp'
        $src = Join-Path $root 'src'
        foreach ($d in $bin, $tmp, (Join-Path $src '_buffer'), (Join-Path $src 't1')) { $null = New-Item -ItemType Directory -Force -Path $d }
        [IO.File]::WriteAllText((Join-Path $src '_buffer\b.parquet'), "b`n")
        [IO.File]::WriteAllBytes((Join-Path $src 't1\f.parquet'), [byte[]](1..200))
        [IO.File]::WriteAllText((Join-Path $src 't1\skip.tmp'), "skip`n")
        foreach ($t in $Tools) { [IO.File]::WriteAllText((Join-Path $bin $t), "#!/bin/sh`nexec /usr/bin/$t `"`$@`"`n") }

        $script = Get-TarStreamScript -Src (ConvertTo-PosixPath $src) -First '_buffer' -Exclude @('*.tmp') -CountPattern '\.parquet$'
        $script = $script.Replace('/tmp/', (ConvertTo-PosixPath $tmp) + '/').Replace("`r`n", "`n")

        $psi = [Diagnostics.ProcessStartInfo]::new($script:Sh)
        $psi.ArgumentList.Add('-s')
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.Environment['PATH'] = $bin
        $p = [Diagnostics.Process]::Start($psi)
        try {
            $ms = [IO.MemoryStream]::new()
            $outTask = $p.StandardOutput.BaseStream.CopyToAsync($ms)
            $errTask = $p.StandardError.ReadToEndAsync()
            $p.StandardInput.Write($script)
            $p.StandardInput.Close()
            $hung = -not $p.WaitForExit($TimeoutSeconds * 1000)
            if ($hung) { try { $p.Kill($true) } catch { } ; $null = $p.WaitForExit(10000) }
            $null = $outTask.Wait(10000)
            $bytes = $ms.ToArray()
            return [pscustomobject]@{
                Hung = $hung
                ExitCode = $(if ($hung) { $null } else { $p.ExitCode })
                ErrorLines = @($(if ($errTask.Wait(10000)) { $errTask.Result } else { '' }) -split "`r?`n" | Where-Object { $_ })
                StdoutBytes = $bytes.Length
                StdoutSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
            }
        } finally {
            $p.Dispose()
        }
    }

    # Every tool the script calls by path (tar -z runs gzip from PATH too).
    $script:AllTools = @('ls', 'mkfifo', 'sha256sum', 'wc', 'tee', 'tar', 'gzip', 'cat', 'head', 'sed', 'grep', 'cut', 'tr')
}

Describe 'the tar container script (Get-TarStreamScript)' {
    It 'streams the archive and reports TAR_RC 0 and a STREAM digest equal to its stdout, when every tool is there' -Skip:(-not $script:PosixSh) {
        # The control: proves the harness runs the script, so a miss below is
        # the script's, not the wrappers'.
        $r = Invoke-TarScript -Tools $script:AllTools -Tag 'all'
        $r.Hung | Should -BeFalse
        $r.ExitCode | Should -Be 0
        $r.ErrorLines | Should -Contain 'TAR_RC 0'
        $r.ErrorLines | Should -Contain 'COUNT 2'
        $r.ErrorLines | Should -Contain "STREAM $($r.StdoutBytes) $($r.StdoutSha256)"
        $r.StdoutBytes | Should -BeGreaterThan 0
    }

    It 'stops at once with RESULT missing-tool <_>, instead of hanging, when the image has no <_>' -Skip:(-not $script:PosixSh) -ForEach @('tee', 'sha256sum') {
        $missing = $_
        $r = Invoke-TarScript -Tools @($script:AllTools | Where-Object { $_ -ne $missing }) -Tag "no-$missing"
        $r.Hung | Should -BeFalse -Because "a missing $missing must not leave the readers waiting on their fifos"
        $r.ErrorLines | Should -Contain "RESULT missing-tool $missing"
        $r.ExitCode | Should -Be 6
        $r.StdoutBytes | Should -Be 0 -Because 'it stops before tar runs'
    }
}
