<#
    Shared by deploy/backup/tests/*.Tests.ps1 (TheHub #63504). Dot-source it
    in BeforeAll.

    Each script under test runs as its own pwsh process, with
    tests\fake-docker first on PATH, a sandbox for a backup root and the fake
    docker's state, and a test-only key. Nothing here can reach the real
    backup root, the real secrets file or the real docker: the backup root
    and the secrets path are always passed, and the secrets path never exists.
#>

$script:BackupDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$script:BackupScript = Join-Path $script:BackupDir 'Backup-MyKronos.ps1'
$script:DrillScript = Join-Path $script:BackupDir 'Test-MyKronosRestore.ps1'
$script:ModulePath = Join-Path $script:BackupDir 'MyKronosBackup.psm1'
$script:FakeBin = Join-Path $PSScriptRoot 'fake-docker'
# A fixed, test-only Fernet key (url-safe base64 of the bytes 0..31). Never a real one.
$script:TestKey = [Convert]::ToBase64String([byte[]](0..31)).Replace('+', '-').Replace('/', '_')
$script:MarkerText = 'PLAINTEXT-63504-'

function New-BackupSandbox {
    param([Parameter(Mandatory)] [string] $Name)
    $dir = Join-Path $TestDrive $Name
    $sb = [pscustomobject]@{
        Root    = $dir
        Backups = Join-Path $dir 'backups'
        Docker  = Join-Path $dir 'docker'
        Secrets = Join-Path $dir 'no-such-secrets.clixml'
    }
    foreach ($d in $sb.Backups, $sb.Docker, (Join-Path $sb.Docker 'volumes'), (Join-Path $sb.Docker 'containers'), (Join-Path $sb.Docker 'backend-tmp')) {
        $null = New-Item -ItemType Directory -Force -Path $d
    }
    return $sb
}

function Start-BackupScript {
    <# Start a backup-chain script as its own process. Returns the process and its output tasks. #>
    param(
        [Parameter(Mandatory)] $Sandbox,
        [Parameter(Mandatory)] [string] $Script,
        [string[]] $Extra = @(),
        [string] $Hang = '',
        # More FAKE_DOCKER_* settings for the fake, e.g. FAKE_DOCKER_CORRUPT.
        [hashtable] $Environment = @{}
    )
    $psi = [Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
    $argv = @('-NoProfile', '-NonInteractive', '-File', $Script, '-BackupRoot', $Sandbox.Backups, '-SecretPath', $Sandbox.Secrets) + $Extra
    foreach ($x in $argv) { $psi.ArgumentList.Add($x) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($k in @($psi.Environment.Keys)) { if ($k -like 'MYKRONOS_BACKUP_*' -or $k -like 'FAKE_DOCKER_*') { $null = $psi.Environment.Remove($k) } }
    $psi.Environment['PATH'] = $script:FakeBin + [IO.Path]::PathSeparator + $env:PATH
    $psi.Environment['FAKE_DOCKER_ROOT'] = $Sandbox.Docker
    $psi.Environment['FAKE_DOCKER_HANG'] = $Hang
    foreach ($k in $Environment.Keys) { $psi.Environment[$k] = [string]$Environment[$k] }
    $psi.Environment['MYKRONOS_BACKUP_ENCRYPTION_KEY'] = $script:TestKey
    $p = [Diagnostics.Process]::Start($psi)
    return [pscustomobject]@{
        Process = $p
        Out     = $p.StandardOutput.ReadToEndAsync()
        Err     = $p.StandardError.ReadToEndAsync()
    }
}

function Wait-BackupScript {
    <# Wait for a started script to exit on its own; returns exit code and output. #>
    param([Parameter(Mandatory)] $Run, [int] $TimeoutSeconds = 240)
    if (-not $Run.Process.WaitForExit($TimeoutSeconds * 1000)) {
        $Run.Process.Kill($true)
        throw "the script did not finish within $TimeoutSeconds s"
    }
    $Run.Process.WaitForExit()
    return [pscustomobject]@{
        ExitCode = $Run.Process.ExitCode
        Output   = $Run.Out.GetAwaiter().GetResult() + $Run.Err.GetAwaiter().GetResult()
    }
}

function Invoke-BackupScript {
    param([Parameter(Mandatory)] $Sandbox, [Parameter(Mandatory)] [string] $Script, [string[]] $Extra = @(), [int] $TimeoutSeconds = 240, [hashtable] $Environment = @{})
    $run = Start-BackupScript -Sandbox $Sandbox -Script $Script -Extra $Extra -Environment $Environment
    try { return Wait-BackupScript -Run $run -TimeoutSeconds $TimeoutSeconds } finally { Stop-FakeDocker }
}

function Lock-BackupRoot {
    <#
        Hold <backup root>\.lock the way a running create holds it (TheHub
        #63504): opened with FileShare.None for as long as the run lives.
        Dispose the result to let go.
    #>
    param([Parameter(Mandatory)] $Sandbox)
    return [IO.File]::Open((Join-Path $Sandbox.Backups '.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
}

function Test-LockFree {
    <# True when nothing holds <backup root>\.lock (or there is none). #>
    param([Parameter(Mandatory)] $Sandbox)
    $p = Join-Path $Sandbox.Backups '.lock'
    if (-not (Test-Path -LiteralPath $p)) { return $true }
    try { $h = [IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None); $h.Dispose(); return $true } catch { return $false }
}

function Wait-ForPath {
    param([Parameter(Mandatory)] [string] $Path, [int] $TimeoutSeconds = 180, $Run)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $Path)) {
        if ($Run -and $Run.Process.HasExited) {
            throw "the script exited ($($Run.Process.ExitCode)) before $Path appeared: $($Run.Out.GetAwaiter().GetResult())$($Run.Err.GetAwaiter().GetResult())"
        }
        if ($sw.Elapsed.TotalSeconds -gt $TimeoutSeconds) { throw "$Path did not appear within $TimeoutSeconds s" }
        Start-Sleep -Milliseconds 250
    }
}

function Stop-FakeDocker {
    <# The fake docker processes a killed script leaves behind. Only ours: their command line names FakeDocker.ps1. #>
    Get-CimInstance Win32_Process -Filter "Name = 'pwsh.exe' OR Name = 'cmd.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and ($_.CommandLine -like '*FakeDocker.ps1*' -or $_.CommandLine -like '*fake-docker\docker.cmd*') } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Find-Plaintext {
    <# Every file under the given paths that holds the fake's plaintext marker. #>
    param([Parameter(Mandatory)] [string[]] $Path)
    foreach ($p in $Path) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue) {
            $text = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($f.FullName))
            if ($text.Contains($script:MarkerText)) { $f.FullName }
        }
    }
}

function New-PlaintextFile {
    param([Parameter(Mandatory)] [string] $Path, [string] $Component = 'leftover', [int] $Bytes = 4096)
    $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path)
    $unit = "$($script:MarkerText)$Component "
    $text = ($unit * [math]::Ceiling($Bytes / $unit.Length)).Substring(0, $Bytes)
    [IO.File]::WriteAllText($Path, $text, [Text.Encoding]::ASCII)
}

function New-FakeContainer {
    <# A container the fake docker knows about, e.g. an orphan from a killed run's `docker create`. #>
    param([Parameter(Mandatory)] $Sandbox, [Parameter(Mandatory)] [string] $Id, [string] $Name = '', [string] $Volume = '')
    [pscustomobject]@{ id = $Id; name = $(if ($Name) { $Name } else { "auto_$Id" }); volume = $Volume } |
        ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path (Join-Path $Sandbox.Docker 'containers') "$Id.json")
}

function Get-CreatedSet {
    <# The set directories under a sandbox's backup root, except the ones named. #>
    param([Parameter(Mandatory)] $Sandbox, [string[]] $Except = @())
    return @(Get-ChildItem -LiteralPath $Sandbox.Backups -Directory -Filter 'mykronos_*' | Where-Object { $Except -notcontains $_.FullName })
}

function Get-SetNameAt {
    param([Parameter(Mandatory)] [datetime] $At)
    return 'mykronos_' + $At.ToString('yyyyMMdd_HHmmss', [Globalization.CultureInfo]::InvariantCulture)
}

function New-FakeSet {
    <# A set directory; with -Manifest, a manifest.json holding those fields. #>
    param([Parameter(Mandatory)] $Sandbox, [Parameter(Mandatory)] [datetime] $Created, [hashtable] $Manifest)
    $dir = Join-Path $Sandbox.Backups (Get-SetNameAt -At $Created)
    $null = New-Item -ItemType Directory -Force -Path $dir
    if ($Manifest) { $Manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $dir 'manifest.json') -Encoding ascii }
    return $dir
}
