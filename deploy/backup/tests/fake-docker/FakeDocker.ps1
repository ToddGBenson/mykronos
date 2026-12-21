<#
    A stand-in for the docker CLI, for deploy/backup/tests only (TheHub #63504).

    It answers the calls Backup-MyKronos.ps1 and Test-MyKronosRestore.ps1
    make, with docker's contract and none of its work. Its state lives under
    $env:FAKE_DOCKER_ROOT:

      volumes\<name>\      a "volume"; files written into it stay until
                           `volume rm`, which refuses while a container uses it
      containers\<id>.json a "container" from `docker create` / `run -d`
      backend-tmp\         the backend container's /tmp
      calls.log            one line per call

    Every byte it hands out as component data is the ASCII text
    PLAINTEXT-63504-<component>, repeated. A test that finds that text in a
    file has found plaintext.

    $env:FAKE_DOCKER_HANG = 'datalake' makes the datalake step hang part-way,
    the way the 2026-12-20 run sat in its copy-out until Task Scheduler killed
    it: after the bytes it has written, it creates <root>\hanging and sleeps.

    A container that streams a component reports, on stderr, its own count
    and SHA-256 of what it wrote (`STREAM <bytes> <sha256>`), as the real
    tar and snapshot scripts do. $env:FAKE_DOCKER_CORRUPT = 'minio' (a comma
    list) makes it report the digest of other bytes for that component: what
    the host would see if the stream lost or changed bytes on the way.
#>
$ErrorActionPreference = 'Stop'
$root = $env:FAKE_DOCKER_ROOT
if (-not $root) { [Console]::Error.WriteLine('FAKE_DOCKER_ROOT is not set'); exit 125 }
$a = @($args | ForEach-Object { "$_" })
Add-Content -LiteralPath (Join-Path $root 'calls.log') -Value ($a -join ' ')
foreach ($d in 'volumes', 'containers', 'backend-tmp') { $null = New-Item -ItemType Directory -Force -Path (Join-Path $root $d) }

$stdout = [Console]::OpenStandardOutput()
function Write-Payload {
    <# Write the component's marker bytes; return the STREAM line its container would print. #>
    param([string] $Component, [long] $Bytes, [IO.Stream] $To)
    $unit = [Text.Encoding]::ASCII.GetBytes("PLAINTEXT-63504-$Component ")
    $block = New-Object byte[] (64 * 1024)
    for ($i = 0; $i -lt $block.Length; $i++) { $block[$i] = $unit[$i % $unit.Length] }
    $hash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    $left = $Bytes
    while ($left -gt 0) {
        $n = [int][math]::Min($left, $block.Length)
        $To.Write($block, 0, $n)
        $hash.AppendData($block, 0, $n)
        $left -= $n
    }
    $To.Flush()
    if (@("$env:FAKE_DOCKER_CORRUPT" -split ',') -contains $Component) { $hash.AppendData([byte[]](1, 2, 3)) }
    $sha = [Convert]::ToHexString($hash.GetHashAndReset()).ToLowerInvariant()
    return "STREAM $Bytes $sha"
}
function Get-PayloadSize {
    param([string] $Component)
    switch ($Component) { 'datalake' { 5MB } 'operational-db' { 256KB } default { 64KB } }
}
function Invoke-Hang {
    param([string] $Component)
    if ($env:FAKE_DOCKER_HANG -eq $Component) {
        Set-Content -LiteralPath (Join-Path $root 'hanging') -Value $Component
        Start-Sleep -Seconds 600
        exit 137
    }
}
function Read-Stdin { if ($a -contains '-i') { return [Console]::In.ReadToEnd() } return '' }
function Get-Component {
    param([string] $Script, [string[]] $Argv)
    if ($Script -match "/src/datalake") { return 'datalake' }
    foreach ($x in $Argv) {
        if ($x -like 'mykronos-concourse_minio-data:*') { return 'minio' }
        if ($x -like 'mykronos-concourse_vault-data:*') { return 'vault-storage' }
    }
    return 'other'
}
function Get-Mount {
    param([string[]] $Argv, [string] $Target)
    for ($i = 0; $i -lt $Argv.Count - 1; $i++) {
        if ($Argv[$i] -eq '-v' -and $Argv[$i + 1] -match "^([^:]+):$([regex]::Escape($Target))(:ro)?$") { return $Matches[1] }
    }
    return $null
}
function Get-Container {
    foreach ($f in Get-ChildItem -LiteralPath (Join-Path $root 'containers') -Filter '*.json') {
        Get-Content -Raw -LiteralPath $f.FullName | ConvertFrom-Json
    }
}
function Get-VolumeDir { param([string] $Name) Join-Path (Join-Path $root 'volumes') $Name }

switch ($a[0]) {
    'version' { '27.0.0-fake'; exit 0 }
    'inspect' {
        if ($a -contains '{{.Config.Image}}') { 'mykronos-backend:fake' } else { 'true' }
        exit 0
    }
    'volume' {
        switch ($a[1]) {
            'create' { $null = New-Item -ItemType Directory -Force -Path (Get-VolumeDir $a[-1]); $a[-1]; exit 0 }
            'inspect' { $a[-1]; exit 0 }
            'ls' { Get-ChildItem -LiteralPath (Join-Path $root 'volumes') -Directory | ForEach-Object { $_.Name }; exit 0 }
            'rm' {
                $code = 0
                foreach ($v in @($a[2..($a.Count - 1)] | Where-Object { -not $_.StartsWith('-') })) {
                    if (@(Get-Container | Where-Object { $_.volume -eq $v }).Count) {
                        [Console]::Error.WriteLine("Error response from daemon: remove ${v}: volume is in use")
                        $code = 1
                        continue
                    }
                    Remove-Item -LiteralPath (Get-VolumeDir $v) -Recurse -Force -ErrorAction SilentlyContinue
                    $v
                }
                exit $code
            }
        }
        exit 0
    }
    'ps' {
        $all = @(Get-Container)
        for ($i = 0; $i -lt $a.Count - 1; $i++) {
            if ($a[$i] -eq '--filter' -and $a[$i + 1] -like 'volume=*') { $all = @($all | Where-Object { $_.volume -eq $a[$i + 1].Substring(7) }) }
            if ($a[$i] -eq '--filter' -and $a[$i + 1] -like 'name=*') { $n = $a[$i + 1].Substring(5); $all = @($all | Where-Object { $_.name -like "*$n*" }) }
        }
        if ($a -contains '{{.Names}}') { $all | ForEach-Object { $_.name } } else { $all | ForEach-Object { $_.id } }
        exit 0
    }
    'create' {
        $id = 'fake' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        [pscustomobject]@{ id = $id; name = "auto_$id"; volume = (Get-Mount -Argv $a -Target '/out') } | ConvertTo-Json -Compress |
            Set-Content -LiteralPath (Join-Path (Join-Path $root 'containers') "$id.json")
        $id
        exit 0
    }
    'rm' {
        foreach ($x in @($a[1..($a.Count - 1)] | Where-Object { -not $_.StartsWith('-') })) {
            foreach ($c in @(Get-Container | Where-Object { $_.id -eq $x -or $_.name -eq $x })) {
                Remove-Item -LiteralPath (Join-Path (Join-Path $root 'containers') "$($c.id).json") -Force
            }
        }
        exit 0
    }
    'cp' {
        $src = $a[1]; $dst = $a[2]
        if ($src -match '^([^:]+):/out/(.+)$') {
            $c = @(Get-Container | Where-Object { $_.id -eq $Matches[1] }) | Select-Object -First 1
            $file = Join-Path (Get-VolumeDir $c.volume) $Matches[2]
            Copy-Item -LiteralPath $file -Destination $dst -Force
            Invoke-Hang -Component ([IO.Path]::GetFileName($Matches[2]) -replace '\.tar\.gz$', '')
            exit 0
        }
        if ($src -match '^[^:]+:/tmp/(.+)$') {
            $fs = [IO.File]::Create($dst)
            try { $null = Write-Payload -Component 'operational-db' -Bytes (Get-PayloadSize 'operational-db') -To $fs } finally { $fs.Dispose() }
            exit 0
        }
        [Console]::Error.WriteLine("fake docker: cp $src not modelled"); exit 1
    }
    'exec' {
        $script = Read-Stdin
        if ($a -contains 'python') {
            # The database snapshot: its RESULT goes to stderr (both the old
            # and the new script are read with stderr merged or collected),
            # and the snapshot's bytes to stdout.
            [Console]::Error.WriteLine('RESULT {"source": "/data/mykronos.db", "integrity": "ok", "tables": {"audit_log": 3}, "bytes": ' + (Get-PayloadSize 'operational-db') + '}')
            $stream = Write-Payload -Component 'operational-db' -Bytes (Get-PayloadSize 'operational-db') -To $stdout
            Invoke-Hang -Component 'operational-db'
            [Console]::Error.WriteLine($stream)
            exit 0
        }
        if ($script -match 'mykronos-backup-') {
            # The leftover-snapshot sweep in the backend's /tmp.
            foreach ($f in Get-ChildItem -LiteralPath (Join-Path $root 'backend-tmp') -Filter 'mykronos-backup-*.db') {
                Remove-Item -LiteralPath $f.FullName -Force
                "REMOVED /tmp/$($f.Name)"
            }
            exit 0
        }
        if ($a -contains 'rm') {
            $p = $a[-1]
            if ($p -like '/tmp/*') { Remove-Item -LiteralPath (Join-Path (Join-Path $root 'backend-tmp') $p.Substring(5)) -Force -ErrorAction SilentlyContinue }
            exit 0
        }
        exit 0
    }
    'run' {
        $script = Read-Stdin
        $component = Get-Component -Script $script -Argv $a
        $stage = Get-Mount -Argv $a -Target '/out'
        if ($stage -and $script -match "/out/([^']+)") {
            # The pre-#63504 shape: tar writes the archive into a scratch volume.
            $null = New-Item -ItemType Directory -Force -Path (Get-VolumeDir $stage)
            $fs = [IO.File]::Create((Join-Path (Get-VolumeDir $stage) $Matches[1]))
            try { $null = Write-Payload -Component $component -Bytes (Get-PayloadSize $component) -To $fs } finally { $fs.Dispose() }
            'TAR_RC 0'; 'ENTRIES 3'; 'COUNT 1'
            exit 0
        }
        if ($script -match '-f -') {
            # The archive on stdout, its summary on stderr.
            $stream = Write-Payload -Component $component -Bytes (Get-PayloadSize $component) -To $stdout
            Invoke-Hang -Component $component
            foreach ($l in 'TAR_RC 0', 'ENTRIES 3', 'COUNT 1', $stream) { [Console]::Error.WriteLine($l) }
            exit 0
        }
        [Console]::Error.WriteLine('fake docker: run not modelled'); exit 1
    }
    default { [Console]::Error.WriteLine("fake docker: $($a[0]) not modelled"); exit 1 }
}
