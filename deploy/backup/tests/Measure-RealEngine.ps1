#Requires -Version 7.2
<#
.SYNOPSIS
    Real-engine check of the backup create's streams (TheHub #63504). Run by
    hand only, never in CI and never on a schedule. Exits non-zero on any miss.

.DESCRIPTION
    The Pester tests beside this file run the backup scripts against a fake
    docker: they prove what the scripts write, and nothing about the Docker
    engine. This proves the engine's half, on this host, with the module from
    the checkout this file lives in and the image the running backend uses:

      1 provenance  the module is that checkout's committed HEAD (no tracked
                    change; -ExpectHead when given), and the image is what
                    `docker inspect --format '{{.Config.Image}}' <backend>`
                    returns, as Backup-MyKronos.ps1 reads it
      2 run -i      random bytes through `docker run --rm -i --log-driver
                    none` into Protect-CommandOutput: the container's own
                    byte count and SHA-256 equal the encryptor's, at -SmallMB
                    and -LargeMB (the real archive is about 700 MB)
      3 exec -i     the same through `docker exec -i` into a throwaway
                    container (the database path), at both sizes
      4 tar         the real tar script (Get-TarStreamScript) in the real
                    image on a synthetic lake: GNU tar, --index-file accepted,
                    TAR_RC 0, ENTRIES n, COUNT m, STREAM equal to what
                    arrived; the archive is completed, decrypts, and
                    Windows' own tar (System32\tar.exe, exit 0) lists
                    exactly n members, _buffer first, no *.tmp
      5 at rest     while item 4 streams, its container's log driver is
                    `none` and its LogPath empty; `docker volume ls` is the
                    same before and after the whole check
      6 kill        TerminateProcess of a pwsh running Protect-CommandOutput
                    mid-stream, alone and with its tree, for `run` and for
                    `exec`: only a .partial is left on the host and it does
                    not open; the run container goes (--rm) once its producer
                    ends; the exec'd process still unlinks its /tmp file
                    (a stand-in with the snapshot script's shape: named
                    file, long named window, unlink, stream, finally)
      7 time        the old pipeline (tar into a volume, docker cp, hash
                    pass, encrypt pass) against the new stream on item 4's
                    lake; for the record, never a miss
      8 cleanup     everything it made is gone at the end: containers,
                    volumes, the work folder, and the docker CLIs it started

    The docker CLIs a killed child started are kept as process objects with
    their handles open, and only ever stopped through those handles: never by
    a bare process id, which Windows may have given to another process by
    the time the check stops it (review M1). It gives the same result started
    from a plain PowerShell window or from Git Bash: the archive is listed
    with Windows' tar by full path, never the first tar on PATH (review M2).

    It refuses to start (exit 2, before it makes anything) unless the caller
    holds the shared docker-test lock as -LockOwner, Windows has -MinFreeGB
    free, the backend container is running, and the work folder's drive has
    room. The estate's memory floor is 4 GB available inside the Docker VM;
    that cannot be read without starting a container, so this reads Windows'
    free memory only, prints a warning saying so, and relies on the shared
    lock, which reads the VM before it grants a slot (review N5).

    It ends with a summary of item, pass or miss and nothing else, no paths
    and no details, for pasting into the public pull request (review N7);
    -Summary prints only that summary on the console.

    Every container it starts is capped (--cpus 2 --memory 2g),
    labelled docker-test-lock.owner=<LockOwner> and named mkmeasure-<stamp>-*,
    and one runs at a time. It never touches a live volume or container (it
    only inspects the backend), never reads the backup root, and never uses
    the backup key: it encrypts with a random key of its own, which is never
    written down or printed.

    EXIT CODES
      0  every item passed
      1  at least one item missed
      2  refused to start: a precondition did not hold; nothing was made

.EXAMPLE
    # While holding the shared docker-test lock as <owner>:
    pwsh -NoProfile -File deploy/backup/tests/Measure-RealEngine.ps1 -LockOwner <owner> -ExpectHead <sha>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $LockOwner,
    [string] $ExpectHead = '',
    [string] $BackendContainer = 'mykronos-backend',
    [int] $SmallMB = 50,
    [int] $LargeMB = 700,
    [int] $LakeFiles = 400,
    [double] $MinFreeGB = 4,
    [string] $WorkRoot = [IO.Path]::GetTempPath(),
    [string] $LockDir = (Join-Path $env:LOCALAPPDATA 'Temp\docker-test.lock'),
    [string] $ResultPath = '',
    [switch] $Summary
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$modulePath = Join-Path $PSScriptRoot '..\MyKronosBackup.psm1'
Import-Module $modulePath -Force

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$prefix = "mkmeasure-$stamp"
$work = Join-Path $WorkRoot $prefix
if (-not $ResultPath) { $ResultPath = Join-Path $WorkRoot "$prefix-result.json" }
$results = New-Object System.Collections.Generic.List[object]
$startedUtc = (Get-Date).ToUniversalTime()

function Add-Result {
    param([string] $Item, [ValidateSet('pass', 'miss', 'info')] [string] $Status, [string] $Detail)
    $results.Add([pscustomobject]@{ item = $Item; status = $Status; detail = $Detail })
    if (-not $Summary) { Write-Host ('{0,-4} {1,-26} {2}' -f $Status.ToUpperInvariant(), $Item, $Detail) }
}

function Write-Detail {
    <# A console line that may carry a path: left out under -Summary (review N7). #>
    param([string] $Text)
    if (-not $Summary) { Write-Host $Text }
}

function Invoke-Docker {
    <# Run docker; return its output lines and exit code. Never throws. #>
    param([Parameter(Mandatory)] [string[]] $Arguments, [string] $InputText)
    $global:LASTEXITCODE = 0
    try {
        if ($PSBoundParameters.ContainsKey('InputText')) { $out = $InputText.Replace("`r`n", "`n") | docker @Arguments 2>&1 }
        else { $out = docker @Arguments 2>&1 }
        $code = $LASTEXITCODE
    } catch { $out = @("$_"); $code = 127 }
    return [pscustomobject]@{ Lines = @($out | ForEach-Object { "$_" }); ExitCode = $code; Text = (@($out | ForEach-Object { "$_" }) -join "`n").Trim() }
}

function Test-LockOwner {
    <# The shared lock's slot 1 is the lock folder itself, slot 2 the folder + '.slot2'; each holds an owner file. #>
    foreach ($d in @($LockDir, "$LockDir.slot2")) {
        $f = Join-Path $d 'owner'
        if ((Test-Path -LiteralPath $f) -and @(Get-Content -LiteralPath $f | Where-Object { $_.Trim() -eq "owner=$LockOwner" }).Count) { return $true }
    }
    return $false
}

function Stop-Refused {
    param([string] $Why)
    Write-Host "REFUSED: $Why"
    Write-Host 'nothing was made; exit 2'
    exit 2
}

function Get-RandomStreamScript {
    <# sh: write Bytes of /dev/urandom to stdout and report the container's own count and SHA-256 (as the tar script does). #>
    param([long] $Bytes, [string] $Tag)
    $sh = @'
for t in mkfifo tee sha256sum wc; do command -v "$t" >/dev/null 2>&1 || { echo "RESULT missing-tool $t" >&2; exit 6; }; done
mkfifo /tmp/TAG.sha.fifo /tmp/TAG.len.fifo || { echo 'RESULT no-fifo' >&2; exit 5; }
sha256sum < /tmp/TAG.sha.fifo > /tmp/TAG.sha &
wc -c < /tmp/TAG.len.fifo > /tmp/TAG.len &
head -c BYTES /dev/urandom | tee /tmp/TAG.sha.fifo /tmp/TAG.len.fifo
wait
echo "STREAM $(tr -d ' ' < /tmp/TAG.len) $(cut -d ' ' -f 1 /tmp/TAG.sha)" >&2
rm -f /tmp/TAG.sha.fifo /tmp/TAG.len.fifo /tmp/TAG.sha /tmp/TAG.len
'@
    return $sh.Replace('TAG', $Tag).Replace('BYTES', "$Bytes")
}

function Remove-HostFile {
    param([string[]] $Path)
    foreach ($p in $Path) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
}

function Test-Stream {
    <# Item 2 or 3: one stream into Protect-CommandOutput, its digest checked; with -Open, completed and decrypted too. #>
    param([string] $Item, [string[]] $DockerArgs, [long] $Bytes, [string] $Tag, [switch] $Open)
    $dest = Join-Path $work "$Tag.hubenc"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $r = Protect-CommandOutput -FilePath $script:DockerExe -ArgumentList $DockerArgs -InputText (Get-RandomStreamScript -Bytes $Bytes -Tag $Tag) -Destination $dest -Key $script:Key
        $secs = $sw.Elapsed.TotalSeconds
        if ($r.ExitCode -ne 0) { Add-Result $Item 'miss' "exit $($r.ExitCode): $(($r.ErrorLines | Select-Object -Last 2) -join ' | ')"; return }
        try { Assert-StreamDigest -ErrorLines $r.ErrorLines -Encrypted $r.Encrypted }
        catch { Add-Result $Item 'miss' "$($_.Exception.Message)"; return }
        if ($r.Encrypted.PlaintextBytes -ne $Bytes) { Add-Result $Item 'miss' "asked for $Bytes bytes, $($r.Encrypted.PlaintextBytes) arrived (and the container agrees)"; return }
        $detail = '{0:N0} bytes, the container''s SHA-256 = the encryptor''s ({1}), {2} frames, {3:N1} s ({4:N1} MB/s)' -f $r.Encrypted.PlaintextBytes, $r.Encrypted.PlaintextSha256.Substring(0, 16), $r.Encrypted.Frames, $secs, ($Bytes / 1MB / [math]::Max($secs, 0.001))
        if ($Open) {
            $done = Complete-BackupStream -Encrypted $r.Encrypted -Key $script:Key
            $out = Join-Path $work "$Tag.out"
            $u = Unprotect-BackupFile -Path $done.Path -Destination $out -Key $script:Key
            Remove-HostFile $out
            if ($u.PlaintextSha256 -ne $r.Encrypted.PlaintextSha256) { Add-Result $Item 'miss' "completed archive decrypts to another SHA-256 ($($u.PlaintextSha256.Substring(0, 16)))"; return }
            $detail += '; completed, and it decrypts to the same SHA-256'
        }
        Add-Result $Item 'pass' $detail
    } catch {
        Add-Result $Item 'miss' "the stream failed: $($_.Exception.Message)"
    } finally {
        Remove-HostFile $dest, "$dest.partial"
    }
}

# A child pwsh that runs one Protect-CommandOutput and writes its result, so
# this process can watch the container while it streams (item 5) or kill the
# child mid-stream (item 6).
$childScript = @'
param([string] $Module, [string] $Docker, [string] $ArgsFile, [string] $InputFile, [string] $Dest, [string] $ResultFile)
$ErrorActionPreference = 'Stop'
Import-Module $Module -Force
$argv = @(Get-Content -LiteralPath $ArgsFile)
$sw = [Diagnostics.Stopwatch]::StartNew()
$r = Protect-CommandOutput -FilePath $Docker -ArgumentList $argv -InputText ([IO.File]::ReadAllText($InputFile)) -Destination $Dest -Key $env:MKMEASURE_KEY
[ordered]@{
    ExitCode = $r.ExitCode; ErrorLines = @($r.ErrorLines); Seconds = $sw.Elapsed.TotalSeconds
    Path = $r.Encrypted.Path; Destination = $r.Encrypted.Destination; PlaintextBytes = $r.Encrypted.PlaintextBytes
    PlaintextSha256 = $r.Encrypted.PlaintextSha256; Frames = $r.Encrypted.Frames; ChunkBytes = $r.Encrypted.ChunkBytes
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ResultFile -Encoding utf8
'@

function Start-Child {
    param([string] $Tag, [string[]] $DockerArgs, [string] $InputText)
    $dir = Join-Path $work $Tag
    $null = New-Item -ItemType Directory -Force -Path $dir
    $argsFile = Join-Path $dir 'args.txt'; Set-Content -LiteralPath $argsFile -Value $DockerArgs -Encoding utf8
    $inFile = Join-Path $dir 'input.sh'; [IO.File]::WriteAllText($inFile, $InputText.Replace("`r`n", "`n"))
    $psi = [Diagnostics.ProcessStartInfo]::new((Get-Process -Id $PID).Path)
    foreach ($a in @('-NoProfile', '-NonInteractive', '-File', $script:ChildPath, '-Module', (Resolve-Path $modulePath).Path, '-Docker', $script:DockerExe,
            '-ArgsFile', $argsFile, '-InputFile', $inFile, '-Dest', (Join-Path $dir "$Tag.hubenc"), '-ResultFile', (Join-Path $dir 'result.json'))) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.Environment['MKMEASURE_KEY'] = $script:Key
    $p = [Diagnostics.Process]::Start($psi)
    return [pscustomobject]@{ Process = $p; Dir = $dir; Dest = (Join-Path $dir "$Tag.hubenc"); Result = (Join-Path $dir 'result.json'); Out = $p.StandardOutput.ReadToEndAsync(); Err = $p.StandardError.ReadToEndAsync() }
}

function Get-ContainerState {
    <# 'running|<log driver>|<log path>' for a container, or '' when there is none. #>
    param([string] $Name)
    $r = Invoke-Docker -Arguments @('inspect', '--format', '{{.State.Running}}|{{.HostConfig.LogConfig.Type}}|{{.LogPath}}', $Name)
    if ($r.ExitCode -ne 0) { return '' }
    return $r.Text
}

function Wait-ContainerGone {
    param([string] $Name, [int] $TimeoutSeconds)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $r = Invoke-Docker -Arguments @('ps', '-a', '-q', '--filter', "name=^/$Name$")
        if ($r.ExitCode -eq 0 -and -not $r.Text) { return $sw.Elapsed.TotalSeconds }
        Start-Sleep -Seconds 2
    }
    return -1
}

function Get-ChildDocker {
    <#
    The docker CLI processes a child pwsh started, as Process objects with
    their handles held open (review M1). While a handle is open Windows does
    not reuse the process id, so HasExited and Kill() on these objects act
    on that docker CLI and never on a later process that got its id. An id
    reused between the query and the open is dropped: what is kept must
    still be a docker CLI that started after its parent.
    #>
    param([Parameter(Mandatory)] [Diagnostics.Process] $Parent)
    try { $parentStart = $Parent.StartTime } catch { return }
    $held = New-Object System.Collections.Generic.List[object]
    foreach ($w in @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($Parent.Id)" -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'docker*' })) {
        $p = $null
        try {
            $p = [Diagnostics.Process]::GetProcessById([int]$w.ProcessId)
            $null = $p.SafeHandle
            if (-not $p.HasExited -and $p.ProcessName -like 'docker*' -and $p.StartTime -ge $parentStart) { $held.Add($p); $p = $null }
        } catch { }
        if ($p) { $p.Dispose() }
    }
    return $held.ToArray()
}

function Test-HeldRunning {
    <# True while a held process has not exited (through its own handle). #>
    param($Process)
    if ($null -eq $Process) { return $false }
    try { return -not $Process.HasExited } catch { return $false }
}

function Stop-HeldProcess {
    <# Stop each held process that is still running, through its own handle, never by id (review M1). #>
    param([object[]] $Held)
    foreach ($p in @($Held)) {
        if (Test-HeldRunning $p) { try { $p.Kill(); $null = $p.WaitForExit(5000) } catch { } }
    }
}

function Test-KilledHost {
    <# What a killed child left on the host: only <tag>.hubenc.partial, and it must not open. #>
    param($Child, [string] $Item)
    $names = @(Get-ChildItem -LiteralPath $Child.Dir -File -Force | Where-Object { $_.Name -notin 'args.txt', 'input.sh' } | ForEach-Object { $_.Name })
    $partial = "$($Child.Dest).partial"
    $expected = Split-Path -Leaf $partial
    if ($names.Count -ne 1 -or $names[0] -ne $expected) { Add-Result "$Item host" 'miss' "left on the host: $(if ($names.Count) { $names -join ', ' } else { 'nothing' }) (expected only $expected)"; return }
    $out = Join-Path $Child.Dir 'opened.out'
    try {
        $null = Unprotect-BackupFile -Path $partial -Destination $out -Key $script:Key
        Remove-HostFile $out
        Add-Result "$Item host" 'miss' "$expected OPENS: a killed stream must never decrypt"
    } catch {
        $msg = "$($_.Exception.Message)"
        if (Test-Path -LiteralPath $out) { Remove-HostFile $out; Add-Result "$Item host" 'miss' "$expected was refused but left an output file" }
        else { Add-Result "$Item host" 'pass' ('only {0} ({1:N0} bytes), and Unprotect-BackupFile refuses it: {2}' -f $expected, (Get-Item -LiteralPath $partial).Length, $msg) }
    }
}

# ---------------------------------------------------------------------------
# Preconditions: checked before anything is made
# ---------------------------------------------------------------------------

$docker = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $docker) { Stop-Refused 'the docker CLI is not on PATH' }
$script:DockerExe = $docker.Source
if (-not (Test-LockOwner)) { Stop-Refused "the shared docker-test lock ($LockDir) is not held by '$LockOwner'; take it first" }
# Review N5: the estate's floor is 4 GB available inside the Docker VM, and
# 1.5 GB free on Windows. The VM's available memory can only be read from
# inside it (a container's /proc/meminfo); `docker info` gives its total, not
# what is available. So this reads Windows, and says that the VM was not read.
$freeGB = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB
if ($freeGB -lt $MinFreeGB) { Stop-Refused ('Windows has {0:N1} GB free, under -MinFreeGB {1}' -f $freeGB, $MinFreeGB) }
$running = Invoke-Docker -Arguments @('inspect', '--format', '{{.State.Running}}', $BackendContainer)
if ($running.ExitCode -ne 0 -or $running.Text -ne 'true') { Stop-Refused "container $BackendContainer is not running: its image is the one to test" }
$needMB = [math]::Max($LargeMB * 2, $LakeFiles * 4) + 512
$drive = Get-PSDrive -Name ((Split-Path -Path $WorkRoot -Qualifier).TrimEnd(':')) -ErrorAction SilentlyContinue
if ($drive -and $drive.Free -lt ($needMB * 1MB)) { Stop-Refused ('the work drive has {0:N0} MB free; this needs about {1:N0}' -f ($drive.Free / 1MB), $needMB) }

$imageRef = (Invoke-Docker -Arguments @('inspect', '--format', '{{.Config.Image}}', $BackendContainer)).Text
$runningId = (Invoke-Docker -Arguments @('inspect', '--format', '{{.Image}}', $BackendContainer)).Text
$refId = (Invoke-Docker -Arguments @('image', 'inspect', '--format', '{{.Id}}', $imageRef)).Text
$caps = @('--cpus', '2', '--memory', '2g', '--label', "docker-test-lock.owner=$LockOwner", '--label', "mkmeasure=$stamp")
$script:Key = ConvertTo-Base64Url -Bytes ([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$volumesBefore = @((Invoke-Docker -Arguments @('volume', 'ls', '-q')).Lines | Where-Object { $_ } | Sort-Object)
$made = @{ Volumes = New-Object System.Collections.Generic.List[string]; Dockers = New-Object System.Collections.Generic.List[object] }
$vmTotal = (Invoke-Docker -Arguments @('info', '--format', '{{.MemTotal}}')).Text
$vmTotalGB = if ($vmTotal -match '^\d+$') { '{0:N1} GB' -f ([double]$vmTotal / 1GB) } else { 'unknown' }

Write-Detail "mkmeasure ${stamp}: $prefix-*, work folder $work, lock owner $LockOwner"
Write-Host ('windows free {0:N1} GB at start (floor -MinFreeGB {1}); Docker VM total {2}' -f $freeGB, $MinFreeGB, $vmTotalGB)
Write-Host 'WARNING: the Docker VM''s available memory was not read (that takes a container). The estate''s 4 GB floor in the VM is the shared lock''s check, made when it granted the slot; do not run this on a slot that was granted without a memory reading.'

try {
    $null = New-Item -ItemType Directory -Force -Path $work
    $script:ChildPath = Join-Path $work 'child.ps1'
    Set-Content -LiteralPath $script:ChildPath -Value $childScript -Encoding utf8

    # -- 1 provenance -------------------------------------------------------
    $head = (& git -C $repo rev-parse HEAD 2>&1 | Out-String).Trim()
    $dirty = @(& git -C $repo status --porcelain --untracked-files=no 2>&1 | Where-Object { $_ })
    if ($LASTEXITCODE -ne 0 -or $head -notmatch '^[0-9a-f]{40}$') { Add-Result '1 provenance: module' 'miss' "not a git checkout: $head" }
    elseif ($dirty.Count) { Add-Result '1 provenance: module' 'miss' "HEAD $head, but $($dirty.Count) tracked file(s) differ from it: $($dirty -join '; ')" }
    elseif ($ExpectHead -and -not $head.StartsWith($ExpectHead.ToLowerInvariant())) { Add-Result '1 provenance: module' 'miss' "HEAD is $head, not $ExpectHead" }
    else { Add-Result '1 provenance: module' 'pass' "MyKronosBackup.psm1 from a clean checkout at $head$(if ($ExpectHead) { ' (= -ExpectHead)' })" }
    if (-not $imageRef) { Add-Result '1 provenance: image' 'miss' "docker inspect of $BackendContainer gave no .Config.Image" }
    else { Add-Result '1 provenance: image' 'pass' "$imageRef (.Config.Image of $BackendContainer, as the create reads it); image id $refId; the backend runs $runningId$(if ($refId -ne $runningId) { ' -- the tag has moved since the backend started; the create would use the tag, so this tests that' })" }
    $img = $imageRef

    # -- 2 run -i -----------------------------------------------------------
    foreach ($mb in @($SmallMB, $LargeMB)) {
        $name = "$prefix-run$mb"
        Test-Stream -Item "2 run -i $mb MB" -Tag "run$mb" -Bytes ([long]$mb * 1MB) -Open:($mb -eq $SmallMB) -DockerArgs (@('run', '--rm', '-i', '--log-driver', 'none', '--network', 'none', '--user', '0:0', '--name', $name) + $caps + @($img, 'sh', '-s'))
        if ((Wait-ContainerGone -Name $name -TimeoutSeconds 60) -lt 0) { Add-Result "2 run -i $mb MB --rm" 'miss' "$name is still there after its stream ended"; $null = Invoke-Docker -Arguments @('rm', '-f', '-v', $name) }
    }

    # -- 4 and 5: the real tar script, watched while it streams --------------
    $tv = Invoke-Docker -Arguments (@('run', '--rm', '--log-driver', 'none', '--network', 'none', '--name', "$prefix-tarversion") + $caps + @($img, 'tar', '--version'))
    $tvLine = @($tv.Lines | Select-Object -First 1)[0]
    if ($tv.ExitCode -eq 0 -and $tvLine -match 'GNU tar') { Add-Result '4 tar: GNU' 'pass' $tvLine } else { Add-Result '4 tar: GNU' 'miss' "tar --version: exit $($tv.ExitCode): $tvLine" }

    $lake = "$prefix-lake"
    $null = Invoke-Docker -Arguments @('volume', 'create', '--label', "mkmeasure=$stamp", $lake); $made.Volumes.Add($lake)
    $seed = 'mkdir -p /d/datalake/_buffer /d/datalake/t1 && i=0; while [ $i -lt FILES ]; do head -c 1048576 /dev/urandom > /d/datalake/t1/f$i.parquet; i=$((i+1)); done; echo b > /d/datalake/_buffer/b.parquet; echo skip > /d/datalake/t1/partial.tmp; du -sm /d/datalake'.Replace('FILES', "$LakeFiles")
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $s = Invoke-Docker -Arguments (@('run', '--rm', '--log-driver', 'none', '--network', 'none', '--user', '0:0', '--name', "$prefix-seed") + $caps + @('-v', "${lake}:/d", $img, 'sh', '-c', $seed))
    Add-Result '4 tar: synthetic lake' $(if ($s.ExitCode -eq 0) { 'info' } else { 'miss' }) ('{0} x 1 MB random .parquet + _buffer/b.parquet + one .tmp, seeded in {1:N1} s: {2}' -f $LakeFiles, $sw.Elapsed.TotalSeconds, $s.Text)

    $tarName = "$prefix-tar"
    $tarScript = Get-TarStreamScript -Src '/src/datalake' -First '_buffer' -Exclude @('*.tmp') -CountPattern '\.parquet$'
    $child = Start-Child -Tag 'tar' -InputText $tarScript -DockerArgs (@('run', '--rm', '-i', '--log-driver', 'none', '--network', 'none', '--user', '0:0', '--name', $tarName) + $caps + @('-v', "${lake}:/src:ro", $img, 'sh', '-s'))
    $seen = @()
    while (-not $child.Process.HasExited) {
        $st = Get-ContainerState -Name $tarName
        if ($st -like 'true|*') { $seen += $st }
        Start-Sleep -Milliseconds 300
    }
    $child.Process.WaitForExit()
    if (-not $seen.Count) { Add-Result '5 at rest: log driver' 'miss' "$tarName was never seen running while it streamed, so its log config was not read" }
    elseif (@($seen | Where-Object { $_ -ne 'true|none|' }).Count) { Add-Result '5 at rest: log driver' 'miss' "while streaming: $(($seen | Select-Object -Unique) -join ', ') (expected true|none|)" }
    else { Add-Result '5 at rest: log driver' 'pass' "read $($seen.Count) times while it streamed: LogConfig.Type none, LogPath empty" }

    if (-not (Test-Path -LiteralPath $child.Result)) {
        Add-Result '4 tar: stream' 'miss' "the stream did not finish: $($child.Err.GetAwaiter().GetResult())"
    } else {
        $res = Get-Content -Raw -LiteralPath $child.Result | ConvertFrom-Json
        $lines = @($res.ErrorLines)
        $rc = ($lines | Where-Object { $_ -like 'TAR_RC *' } | Select-Object -Last 1)
        $entries = [long](($lines | Where-Object { $_ -like 'ENTRIES *' } | Select-Object -Last 1) -replace '^ENTRIES\s*', '')
        $count = [long](($lines | Where-Object { $_ -like 'COUNT *' } | Select-Object -Last 1) -replace '^COUNT\s*', '')
        $script:NewSeconds = [double]$res.Seconds
        $enc = [pscustomobject]@{ Path = $res.Path; Destination = $res.Destination; PlaintextBytes = [long]$res.PlaintextBytes; PlaintextSha256 = $res.PlaintextSha256; Frames = $res.Frames; ChunkBytes = [int]$res.ChunkBytes }
        $digestOk = $true
        try { Assert-StreamDigest -ErrorLines $lines -Encrypted $enc } catch { $digestOk = $false; $digestWhy = "$($_.Exception.Message)" }
        if ($res.ExitCode -ne 0 -or $rc -ne 'TAR_RC 0') { Add-Result '4 tar: stream' 'miss' "exit $($res.ExitCode), $rc; stderr: $(($lines | Select-Object -First 4) -join ' | ')" }
        elseif (-not $digestOk) { Add-Result '4 tar: stream' 'miss' $digestWhy }
        elseif ($count -ne $LakeFiles + 1) { Add-Result '4 tar: stream' 'miss' "COUNT $count, expected $($LakeFiles + 1) .parquet members" }
        else {
            Add-Result '4 tar: stream' 'pass' ('TAR_RC 0, ENTRIES {0}, COUNT {1}; --index-file accepted; STREAM {2:N0} bytes, SHA-256 equal to the encryptor''s; {3:N1} s' -f $entries, $count, $enc.PlaintextBytes, $res.Seconds)
            try {
                $done = Complete-BackupStream -Encrypted $enc -Key $script:Key
                $tgz = Join-Path $work 'tar\lake.tar.gz'
                $u = Unprotect-BackupFile -Path $done.Path -Destination $tgz -Key $script:Key
                # Review M2: Windows' own tar by full path, never the first tar
                # on PATH. Started from Git Bash that is GNU tar, which reads
                # the C: of a Windows path as a remote host and lists nothing.
                $hostTar = Join-Path $env:SystemRoot 'System32\tar.exe'
                if (-not (Test-Path -LiteralPath $hostTar -PathType Leaf)) { Add-Result '4 tar: lists' 'miss' 'no System32\tar.exe on this host to list the archive' }
                else {
                    $global:LASTEXITCODE = 0
                    $listed = @(& $hostTar -tzf $tgz 2>&1)
                    $listRc = $LASTEXITCODE
                    $listErr = @($listed | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
                    $members = @($listed | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" } | Where-Object { $_ })
                    $firstOk = $members.Count -and $members[0] -like '_buffer*'
                    $tmp = @($members | Where-Object { $_ -like '*.tmp' })
                    if ($listRc -ne 0 -or $listErr.Count) { Add-Result '4 tar: lists' 'miss' "System32\tar.exe -tzf exited $listRc$(if ($listErr.Count) { ': ' + (($listErr | Select-Object -First 2) -join ' | ') })" }
                    elseif ($u.PlaintextSha256 -ne $enc.PlaintextSha256) { Add-Result '4 tar: lists' 'miss' 'the completed archive decrypts to another SHA-256' }
                    elseif ($members.Count -ne $entries) { Add-Result '4 tar: lists' 'miss' "tar -tzf lists $($members.Count) members, the container's ENTRIES says $entries" }
                    elseif (-not $firstOk) { Add-Result '4 tar: lists' 'miss' "the first member is $($members[0]), not _buffer" }
                    elseif ($tmp.Count) { Add-Result '4 tar: lists' 'miss' "*.tmp archived: $($tmp -join ', ')" }
                    else { Add-Result '4 tar: lists' 'pass' "completed, decrypts to the streamed SHA-256, and System32\tar.exe -tzf (exit 0) lists exactly $entries members, $($members[0]) first, no *.tmp" }
                }
                Remove-HostFile $tgz, $done.Path
            } catch { Add-Result '4 tar: lists' 'miss' "$($_.Exception.Message)" }
        }
    }
    if ((Wait-ContainerGone -Name $tarName -TimeoutSeconds 60) -lt 0) { Add-Result '4 tar: --rm' 'miss' "$tarName is still there"; $null = Invoke-Docker -Arguments @('rm', '-f', '-v', $tarName) }

    # -- 7 old pipeline against the new, for the record ----------------------
    $stage = "$prefix-stage"
    $null = Invoke-Docker -Arguments @('volume', 'create', '--label', "mkmeasure=$stamp", $stage); $made.Volumes.Add($stage)
    $oldSh = @'
cd /src/datalake || exit 3
set --
if [ -e _buffer ]; then set -- _buffer; fi
for f in $(ls -A); do [ "$f" = _buffer ] || set -- "$@" "$f"; done
tar -czvf /out/datalake.tar.gz --exclude='*.tmp' "$@" >/tmp/list 2>/tmp/err
echo "TAR_RC $?"
'@
    $oldDir = Join-Path $work 'old'; $null = New-Item -ItemType Directory -Force -Path $oldDir
    $plain = Join-Path $oldDir 'datalake.tar.gz'
    $t = [ordered]@{}
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $o = Invoke-Docker -InputText $oldSh -Arguments (@('run', '--rm', '-i', '--log-driver', 'none', '--network', 'none', '--user', '0:0', '--name', "$prefix-old") + $caps + @('-v', "${lake}:/src:ro", '-v', "${stage}:/out", $img, 'sh', '-s'))
    $t.tar = $sw.Elapsed.TotalSeconds; $sw.Restart()
    $cp = Invoke-Docker -Arguments (@('create', '--log-driver', 'none', '--name', "$prefix-cp") + $caps + @('-v', "${stage}:/out", $img))
    $null = Invoke-Docker -Arguments @('cp', "$prefix-cp:/out/datalake.tar.gz", $plain)
    $null = Invoke-Docker -Arguments @('rm', '-f', '-v', "$prefix-cp")
    $t.cp = $sw.Elapsed.TotalSeconds; $sw.Restart()
    if ($o.Text -notmatch 'TAR_RC 0' -or $cp.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $plain)) {
        Add-Result '7 time: old vs new' 'info' "the old pipeline did not complete (tar: $($o.Text); create exit $($cp.ExitCode)); no comparison"
    } else {
        $null = Get-FileSha256 -Path $plain
        $t.hash = $sw.Elapsed.TotalSeconds; $sw.Restart()
        $null = Protect-BackupFile -Path $plain -Destination "$plain.hubenc" -Key $script:Key
        $t.encrypt = $sw.Elapsed.TotalSeconds
        $oldTotal = $t.tar + $t.cp + $t.hash + $t.encrypt
        Add-Result '7 time: old vs new' 'info' ('old {0:N1} s (tar into a volume {1:N1}, docker cp {2:N1}, hash {3:N1}, encrypt {4:N1}; {5:N0} bytes of plaintext on the host meanwhile) vs new {6:N1} s streamed, no plaintext file' -f $oldTotal, $t.tar, $t.cp, $t.hash, $t.encrypt, (Get-Item -LiteralPath $plain).Length, $script:NewSeconds)
    }
    Remove-HostFile $plain, "$plain.hubenc"
    foreach ($v in @($lake, $stage)) { $null = Invoke-Docker -Arguments @('volume', 'rm', '-f', $v) }

    # -- 6 kill: docker run ---------------------------------------------------
    $slow = 'i=0; while [ $i -lt 60 ]; do head -c 1048576 /dev/urandom; sleep 1; i=$((i+1)); done'
    foreach ($mode in 'alone', 'tree') {
        $item = "6 kill run ($mode)"
        $name = "$prefix-kill-run-$mode"
        $child = Start-Child -Tag "kill-run-$mode" -InputText $slow -DockerArgs (@('run', '--rm', '-i', '--log-driver', 'none', '--network', 'none', '--user', '0:0', '--name', $name) + $caps + @($img, 'sh', '-s'))
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ((Get-ContainerState -Name $name) -notlike 'true|*' -and $sw.Elapsed.TotalSeconds -lt 90 -and -not $child.Process.HasExited) { Start-Sleep -Milliseconds 500 }
        Start-Sleep -Seconds 12
        if ($child.Process.HasExited) { Add-Result $item 'miss' "the stream ended before the kill: $($child.Err.GetAwaiter().GetResult())"; continue }
        $clis = @(Get-ChildDocker -Parent $child.Process)
        foreach ($c in $clis) { $made.Dockers.Add($c) }
        if ($mode -eq 'alone') { $child.Process.Kill() } else { $child.Process.Kill($true) }
        $null = $child.Process.WaitForExit(30000)
        Start-Sleep -Seconds 3
        $after = Get-ContainerState -Name $name
        $cliAlive = @($clis | Where-Object { Test-HeldRunning $_ })
        Add-Result "$item engine" 'info' ("3 s after TerminateProcess of the pwsh{0}: the container is {1}; the docker CLI it started is {2}" -f $(if ($mode -eq 'tree') { ' and its tree' } else { ' alone' }), $(if ($after -like 'true|*') { 'still running' } elseif ($after) { "stopped ($after)" } else { 'gone' }), $(if ($cliAlive.Count) { 'still alive' } else { 'gone' }))
        Test-KilledHost -Child $child -Item $item
        $gone = Wait-ContainerGone -Name $name -TimeoutSeconds 120
        if ($gone -lt 0) { Add-Result "$item --rm" 'miss' "$name is still there 120 s after the kill; removed by this check"; $null = Invoke-Docker -Arguments @('rm', '-f', '-v', $name) }
        else { Add-Result "$item --rm" 'pass' ('{0} was removed by --rm, {1:N0} s after the check began waiting (its producer runs about 60 s)' -f $name, $gone) }
        Stop-HeldProcess $cliAlive
    }

    # -- 3 and 6: docker exec, into a throwaway container ------------------
    $execName = "$prefix-exec"
    $ex = Invoke-Docker -Arguments (@('run', '-d', '--log-driver', 'none', '--network', 'none', '--name', $execName) + $caps + @('--entrypoint', 'sleep', $img, '3600'))
    if ($ex.ExitCode -ne 0) { Add-Result '3 exec -i' 'miss' "could not start the throwaway container: $($ex.Text)" }
    else {
        foreach ($mb in @($SmallMB, $LargeMB)) {
            Test-Stream -Item "3 exec -i $mb MB" -Tag "exec$mb" -Bytes ([long]$mb * 1MB) -Open:($mb -eq $SmallMB) -DockerArgs @('exec', '-i', $execName, 'sh', '-s')
        }
        # The snapshot script's shape: the file is named for a long window
        # (SQLite's backup, integrity_check, the row counts), then unlinked
        # before the first byte is sent, with a `finally` that unlinks too.
        $mimic = @'
import os, sys, time
data = os.fdopen(os.dup(1), "wb")
os.dup2(2, 1)
sys.stdout = sys.stderr
os.umask(0o077)
snap = sys.argv[1]
try:
    with open(snap, "wb") as f:
        f.write(os.urandom(32 << 20))
    time.sleep(40)
    sys.stderr.write("RESULT {}\n")
    sys.stderr.flush()
    with open(snap, "rb") as f:
        os.unlink(snap)
        while True:
            block = f.read(1 << 20)
            if not block:
                break
            data.write(block)
    data.flush()
finally:
    try:
        os.unlink(snap)
    except FileNotFoundError:
        pass
'@
        foreach ($mode in 'alone', 'tree') {
            $item = "6 kill exec ($mode)"
            $snap = "/tmp/mykronos-backup-mkmeasure-$mode.db"
            $child = Start-Child -Tag "kill-exec-$mode" -InputText $mimic -DockerArgs @('exec', '-i', $execName, 'python', '-', $snap)
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($sw.Elapsed.TotalSeconds -lt 60 -and -not $child.Process.HasExited) {
                if ((Invoke-Docker -Arguments @('exec', $execName, 'test', '-e', $snap)).ExitCode -eq 0) { break }
                Start-Sleep -Milliseconds 500
            }
            Start-Sleep -Seconds 3
            if ($child.Process.HasExited) { Add-Result $item 'miss' "the snapshot stand-in ended before the kill: $($child.Err.GetAwaiter().GetResult())"; continue }
            $clis = @(Get-ChildDocker -Parent $child.Process)
            foreach ($c in $clis) { $made.Dockers.Add($c) }
            $named = (Invoke-Docker -Arguments @('exec', $execName, 'test', '-e', $snap)).ExitCode -eq 0
            if ($mode -eq 'alone') { $child.Process.Kill() } else { $child.Process.Kill($true) }
            $null = $child.Process.WaitForExit(30000)
            Start-Sleep -Seconds 3
            # How many processes in the container still have the stand-in's
            # file on their command line (this probe's own is `python -`).
            $probe = @'
import os
me = os.getpid()
n = 0
for p in os.listdir("/proc"):
    if not p.isdigit() or int(p) == me:
        continue
    try:
        with open("/proc/%s/cmdline" % p, "rb") as f:
            if SNAP in f.read():
                n += 1
    except OSError:
        pass
print(n)
'@.Replace('SNAP', "b'$snap'")
            $alive = (Invoke-Docker -Arguments @('exec', '-i', $execName, 'python', '-') -InputText $probe).Text
            Add-Result "$item engine" 'info' ("killed while the file was named: {0}; 3 s after TerminateProcess of the pwsh{1}, the process in the container is {2}" -f $named, $(if ($mode -eq 'tree') { ' and its tree' } else { ' alone' }), $(if ($alive -eq '0') { 'gone' } elseif ($alive -match '^\d+$') { 'still running' } else { "unknown ($alive)" }))
            Test-KilledHost -Child $child -Item $item
            # The named window is 40 s; give it that and 30 s more to unlink.
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $stillNamed = $true
            while ($sw.Elapsed.TotalSeconds -lt 75) {
                if ((Invoke-Docker -Arguments @('exec', $execName, 'test', '-e', $snap)).ExitCode -ne 0) { $stillNamed = $false; break }
                Start-Sleep -Seconds 2
            }
            $unlinkedAfter = $sw.Elapsed.TotalSeconds
            # Review N6: right after the unlink the stand-in is still writing
            # its 32 MB, so a probe then says "still running" whether or not
            # the engine discards the output. Give it 10 s to finish or block.
            Start-Sleep -Seconds 10
            $aliveEnd = (Invoke-Docker -Arguments @('exec', '-i', $execName, 'python', '-') -InputText $probe).Text
            if (-not $named) { Add-Result "$item unlink" 'miss' 'the kill did not land while the file was named, so this proves nothing about the unlink' }
            elseif ($stillNamed) { Add-Result "$item unlink" 'miss' "$snap is still there 75 s after the kill: the engine stopped the process before its unlink, so a kill leaves the snapshot by name until the next run's sweep (process alive 10 s later: $aliveEnd)" }
            else { Add-Result "$item unlink" 'pass' ('the process in the container unlinked {0} by itself, {1:N0} s after the check began waiting; 10 s after that it is {2}' -f $snap, $unlinkedAfter, $(if ($aliveEnd -eq '0') { 'gone' } else { "still running ($aliveEnd), with no reader for its stdout" })) }
            $null = Invoke-Docker -Arguments @('exec', '-u', '0', $execName, 'rm', '-f', $snap)
            Stop-HeldProcess $clis
        }
    }
    $null = Invoke-Docker -Arguments @('rm', '-f', '-v', $execName)
} catch {
    Add-Result 'the check itself' 'miss' "it stopped: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
} finally {
    # -- 8 cleanup ---------------------------------------------------------
    Stop-HeldProcess $made.Dockers.ToArray()
    $left =@((Invoke-Docker -Arguments @('ps', '-a', '-q', '--filter', "label=mkmeasure=$stamp")).Lines | Where-Object { $_ })
    if ($left.Count) { $null = Invoke-Docker -Arguments (@('rm', '-f', '-v') + $left) }
    foreach ($v in $made.Volumes) { $null = Invoke-Docker -Arguments @('volume', 'rm', '-f', $v) }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

$leftC = @((Invoke-Docker -Arguments @('ps', '-a', '--filter', "label=mkmeasure=$stamp", '--format', '{{.Names}}')).Lines | Where-Object { $_ })
$leftV = @((Invoke-Docker -Arguments @('volume', 'ls', '-q', '--filter', "label=mkmeasure=$stamp")).Lines | Where-Object { $_ })
$leftD = @($made.Dockers | Where-Object { Test-HeldRunning $_ } | ForEach-Object { $_.Id })
foreach ($p in $made.Dockers) { $p.Dispose() }
if ($leftC.Count -or $leftV.Count -or $leftD.Count -or (Test-Path -LiteralPath $work)) {
    Add-Result '8 cleanup' 'miss' "left: containers [$($leftC -join ', ')], volumes [$($leftV -join ', ')], docker CLIs [$($leftD -join ', ')], work folder $(Test-Path -LiteralPath $work)"
} else {
    Add-Result '8 cleanup' 'pass' "no container, volume, docker CLI or work folder of $prefix is left; every container ran capped (--cpus 2 --memory 2g) under the lock owner label $LockOwner"
}
$volumesAfter = @((Invoke-Docker -Arguments @('volume', 'ls', '-q')).Lines | Where-Object { $_ } | Sort-Object)
$diff = @(Compare-Object -ReferenceObject $volumesBefore -DifferenceObject $volumesAfter -ErrorAction SilentlyContinue)
if ($diff.Count) { Add-Result '5 at rest: volumes' 'miss' "docker volume ls differs from the start: $(($diff | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ', ')" }
else { Add-Result '5 at rest: volumes' 'pass' "docker volume ls is the same before and after ($($volumesBefore.Count) volumes)" }

$misses = @($results | Where-Object { $_.status -eq 'miss' })
$report = [ordered]@{
    check = 'Measure-RealEngine (TheHub #63504)'; started_utc = $startedUtc.ToString('o'); finished_utc = (Get-Date).ToUniversalTime().ToString('o')
    head = $head; image = $imageRef; image_id = $refId; backend_image_id = $runningId; lock_owner = $LockOwner
    sizes_mb = @($SmallMB, $LargeMB); lake_files = $LakeFiles
    verdict = $(if ($misses.Count) { 'miss' } else { 'pass' }); exit_code = $(if ($misses.Count) { 1 } else { 0 })
    results = $results.ToArray()
}
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $ResultPath -Encoding utf8
Write-Detail "result file: $ResultPath"
Write-Detail "--- $($results.Count) result(s), $($misses.Count) miss(es): exit $(if ($misses.Count) { 1 } else { 0 }) ---"

# Review N7: the item list only, for the public pull request. Item names are
# fixed text and sizes; no detail, path, image name or id is printed here.
Write-Host ''
Write-Host '--- summary for the pull request (item list only) ---'
Write-Host ('Measure-RealEngine at {0}' -f $(if ($head -match '^[0-9a-f]{40}$') { $head } else { 'an unknown head' }))
foreach ($r in $results) { Write-Host ('- {0}: {1}' -f $r.item, $r.status) }
Write-Host ('{0} item(s): {1} pass, {2} miss, {3} info; exit {4}' -f $results.Count, @($results | Where-Object { $_.status -eq 'pass' }).Count, $misses.Count, @($results | Where-Object { $_.status -eq 'info' }).Count, $(if ($misses.Count) { 1 } else { 0 }))
exit $(if ($misses.Count) { 1 } else { 0 })
