# TheHub #63504. Measure-RealEngine.ps1 is run by hand against the real
# engine and never in CI; these pin the parts of it that can be checked with
# no Docker: how it stops the docker CLIs a killed child started (review M1),
# which tar lists the archive (review M2), and its refusal path.
#   pwsh -NoProfile -c "Invoke-Pester deploy/backup/tests/MeasureRealEngine.Tests.ps1"

BeforeAll {
    $script:MeasurePath = Join-Path $PSScriptRoot 'Measure-RealEngine.ps1'
    $script:MeasureText = Get-Content -Raw -LiteralPath $script:MeasurePath

    # The script runs on load, so its helpers are taken from its syntax tree.
    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($script:MeasurePath, [ref]$tokens, [ref]$errors)
    $script:ParseErrors = @($errors)
    foreach ($name in 'Get-ChildDocker', 'Test-HeldRunning', 'Stop-HeldProcess') {
        $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
        if ($fn) { . ([scriptblock]::Create($fn.Extent.Text)) }
    }

    function Start-Probe {
        <# A child of this process under Name: a copy of Windows' ping, so it can be named like a docker CLI. #>
        param([string] $Name)
        $exe = Join-Path $TestDrive "$Name.exe"
        if (-not (Test-Path -LiteralPath $exe)) { Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\PING.EXE') -Destination $exe }
        $psi = [Diagnostics.ProcessStartInfo]::new($exe)
        foreach ($a in '-n', '120', '127.0.0.1') { $psi.ArgumentList.Add($a) }
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        return [Diagnostics.Process]::Start($psi)
    }
}

Describe 'Measure-RealEngine.ps1' {
    It 'parses' {
        $script:ParseErrors | Should -BeNullOrEmpty
    }

    It 'never stops a process by a bare id (review M1)' {
        $script:MeasureText | Should -Not -Match 'Stop-Process'
        $script:MeasureText | Should -Not -Match 'Get-ChildDocker -ParentId'
    }

    It 'keeps the docker CLIs a child started as process objects, and only those' {
        $me = [Diagnostics.Process]::GetCurrentProcess()
        $docker = Start-Probe -Name 'docker-probe-63504'
        $other = Start-Probe -Name 'notdocker-probe-63504'
        try {
            $held = @(Get-ChildDocker -Parent $me)
            $mine = @($held | Where-Object { $_.Id -eq $docker.Id })
            $mine.Count | Should -Be 1
            $mine[0] | Should -BeOfType [Diagnostics.Process]
            @($held | Where-Object { $_.Id -eq $other.Id }).Count | Should -Be 0
            Test-HeldRunning $mine[0] | Should -BeTrue
        } finally {
            foreach ($p in $docker, $other) { try { $p.Kill() } catch { } ; $p.Dispose() }
        }
    }

    It 'stops a held docker CLI through its own handle, and leaves an exited one alone' {
        $me = [Diagnostics.Process]::GetCurrentProcess()
        $a = Start-Probe -Name 'docker-probe-63504'
        $b = Start-Probe -Name 'docker-probe-63504'
        try {
            $held = @(Get-ChildDocker -Parent $me | Where-Object { $_.Id -in $a.Id, $b.Id })
            $held.Count | Should -Be 2
            $b.Kill(); $null = $b.WaitForExit(10000)
            $heldB = $held | Where-Object { $_.Id -eq $b.Id }
            Test-HeldRunning $heldB | Should -BeFalse
            { Stop-HeldProcess $held } | Should -Not -Throw
            $a.WaitForExit(10000) | Should -BeTrue
            @($held | Where-Object { Test-HeldRunning $_ }).Count | Should -Be 0
        } finally {
            foreach ($p in $a, $b) { try { $p.Kill() } catch { } ; $p.Dispose() }
        }
    }

    It 'lists the archive with Windows'' own tar by full path and reads its exit code (review M2)' {
        $script:MeasureText | Should -Match ([regex]::Escape("Join-Path `$env:SystemRoot 'System32\tar.exe'"))
        $script:MeasureText | Should -Not -Match 'Get-Command tar'
        $script:MeasureText | Should -Match '\$listRc = \$LASTEXITCODE'
    }

    It 'refuses with exit 2, and makes nothing, when the lock is not held' {
        $work = Join-Path $TestDrive 'refuse-work'
        $lock = Join-Path $TestDrive 'no-such-lock'
        $null = New-Item -ItemType Directory -Force -Path $work
        $out = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $script:MeasurePath -LockOwner 'pester-63504' -LockDir $lock -WorkRoot $work 2>&1
        $LASTEXITCODE | Should -Be 2
        ($out -join "`n") | Should -Match 'REFUSED'
        @(Get-ChildItem -LiteralPath $work -Force).Count | Should -Be 0
        Test-Path -LiteralPath $lock | Should -BeFalse
    }
}
