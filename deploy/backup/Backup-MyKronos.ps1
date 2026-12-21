#Requires -Version 7.2
<#
.SYNOPSIS
    Nightly backup of Mykronos's state: snapshot, encrypt, upload, prune, manifest.

.DESCRIPTION
    TheHub #60842. Until this existed Mykronos had no backup of anything: the
    operational database, the lake, MinIO and Vault's storage each lived in
    exactly one Docker volume on one host.

    WHAT IS BACKED UP (each becomes one HUBENC1-encrypted file in the set)

      operational-db  /data/mykronos.db in mykronos-backend. SQLite in WAL
                      mode, so it is copied with SQLite's online backup API
                      INSIDE the running backend (the process that owns the
                      file), never by copying the file: a file copy of a WAL
                      database taken mid-write is a torn database. The copy
                      is integrity-checked and its per-table row counts are
                      recorded for the restore drill to compare against.
      datalake        /data/datalake from the same volume: Parquet partitions,
                      the compaction buffer, archived raw scan output.
      minio           the whole MinIO data volume (artifacts and SBOMs).
      vault-storage   Vault's file storage, which Vault keeps encrypted under
                      its own barrier. NOT the unseal key or root token -- see
                      the exclusions in MyKronosBackup.psm1 and #60836.

    Each volume is read through a throwaway container with the volume mounted
    READ-ONLY (`docker run --rm --network none -v vol:/src:ro`). Nothing in
    this script writes to a live volume or restarts a live container.

    NO PLAINTEXT ON DISK (TheHub #63504). Each component leaves its container
    on stdout and goes straight into the HUBENC1 encryptor
    (Protect-CommandOutput): no plaintext file is made on this host, and none
    in a scratch volume. Until #63504 each archive was written in the clear
    to a scratch volume and to <set>\.staging, and removed at the end; on
    2026-12-20 Task Scheduler's time limit killed the run (TerminateProcess,
    which runs no finally block) and 666 MB of plaintext stayed in both
    places. Now a kill leaves only a <component>.hubenc.partial, which is
    ciphertext and does not open. The one plaintext copy outside a container's
    memory is the database snapshot, for the seconds SQLite takes to write it,
    in the backend's own /tmp: the snapshot script unlinks it before a byte
    leaves, inside the container, where killing this script cannot stop it.

    LEFTOVERS. After it takes the lock and before it writes anything, a run
    removes what an earlier run that never finished left: any <set>\.staging
    and any mykronos-backup-stage-* volume (the old shape), with the stopped
    containers that pin such a volume, and any /tmp/mykronos-backup-* in the
    backend. Each removal is logged and listed in the manifest
    (`leftovers_removed`); one it cannot remove fails the run. The dry run
    lists them and removes nothing.

    WHAT IS NOT, and why, is written into every manifest (registry: 83 GB of
    images rebuilt from source; Concourse's database and worker caches:
    regenerated from the repo).

    CONSISTENCY. The database snapshot is transactionally consistent. The
    volume tars are taken live. Lake Parquet files are written to a .tmp and
    renamed (lake/compaction.py), so a tar sees whole files; `.tmp` files are
    excluded; and the compaction buffer is archived FIRST, so a compaction
    that runs mid-tar can duplicate buffered rows into the archive but cannot
    drop them. MinIO objects written during the window can be torn; at 03:00
    that window is normally empty.

    EXIT CODES
      0  every component captured and encrypted, and the offsite copy landed
      1  a component or the offsite upload failed, or the run refused to start
      2  the local set is complete but there is no offsite copy because no SAS
         is configured -- one copy in the same room as its source

    Fails closed on encryption: with no key, or a malformed one, it refuses
    before it snapshots anything and creates no set directory.

.PARAMETER DryRun
    Print the plan -- components, sources, commands, destination, what would
    be pruned -- and the preflight findings, without writing anything.

.EXAMPLE
    pwsh -File deploy/backup/Backup-MyKronos.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [string] $BackupRoot = (Join-Path $env:USERPROFILE 'Backups\mykronos'),
    [string] $BackendContainer = 'mykronos-backend',
    [string] $DataVolume = 'mykronos_mykronos-data',
    [string] $MinioVolume = 'mykronos-concourse_minio-data',
    [string] $VaultVolume = 'mykronos-concourse_vault-data',
    # Image for the throwaway tar containers. Default: whatever image the
    # running backend uses -- already on this host, has sh, GNU tar and
    # python, so nothing is pulled at 03:00.
    [string] $ToolImage = '',
    [int] $RetainDays = 7,
    [int] $MinKeep = 3,
    [int] $MinFreeGB = 20,
    [string] $SecretPath = '',
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'MyKronosBackup.psm1') -Force

if (-not $SecretPath) { $SecretPath = Get-DefaultSecretPath }
$script:LogPath = $null

function Say {
    param([string] $Message)
    Write-BackupLog -Message $Message -LogPath $script:LogPath
}

function Invoke-Docker {
    <# Run docker, return its output lines and exit code. Never throws. #>
    param([Parameter(Mandatory)] [string[]] $Arguments, [string] $InputText)
    $global:LASTEXITCODE = 0
    try {
        if ($PSBoundParameters.ContainsKey('InputText')) {
            $out = $InputText.Replace("`r`n", "`n") | docker @Arguments 2>&1
        } else {
            $out = docker @Arguments 2>&1
        }
        $code = $LASTEXITCODE
    } catch {
        $out = @("$_")
        $code = 127
    }
    return [pscustomobject]@{ Lines = @($out | ForEach-Object { "$_" }); ExitCode = $code }
}

$script:DockerExe = $null
function Get-DockerExe {
    <# The docker CLI as a file path, for Protect-CommandOutput, which starts it as a process. #>
    if (-not $script:DockerExe) {
        $c = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $c) { throw 'the docker CLI is not on PATH' }
        $script:DockerExe = $c.Source
    }
    return $script:DockerExe
}

function Find-BackupLeftover {
    <#
        What earlier runs that never finished left on this host, read-only
        (TheHub #63504). This script writes neither a .staging folder nor a
        scratch volume, so either one is a leftover from a killed run of the
        old shape. The backend's /tmp is checked only by Remove-BackupLeftover:
        looking in it means running a command in a container.
    #>
    $found = New-Object System.Collections.Generic.List[object]
    if (Test-Path -LiteralPath $BackupRoot) {
        foreach ($d in Get-ChildItem -LiteralPath $BackupRoot -Directory -Force | Where-Object { $_.Name -match '^mykronos_\d{8}_\d{6}$' }) {
            $st = Join-Path $d.FullName '.staging'
            if (-not (Test-Path -LiteralPath $st)) { continue }
            $files = @(Get-ChildItem -LiteralPath $st -Recurse -File -Force -ErrorAction SilentlyContinue)
            $bytes = [long]($files | Measure-Object -Property Length -Sum).Sum
            $found.Add([pscustomobject]@{ Kind = 'staging'; Target = $st; Label = $st; Detail = ('{0} file(s), {1:N0} bytes, plaintext' -f $files.Count, $bytes) })
        }
    }
    $vl = Invoke-Docker -Arguments @('volume', 'ls', '-q')
    if ($vl.ExitCode -eq 0) {
        foreach ($v in @($vl.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^mykronos-backup-stage-[A-Za-z0-9_.-]+$' })) {
            $found.Add([pscustomobject]@{ Kind = 'stage-volume'; Target = $v; Label = "volume $v"; Detail = 'a scratch volume an archive was written into in plaintext' })
        }
    }
    return $found.ToArray()
}

function Remove-BackupLeftover {
    <#
        Remove what Find-BackupLeftover found, and any database snapshot left
        in the backend's /tmp. Returns Removed and Failed, one line each.
        Called only with the lock held, so no other run's files are touched.
    #>
    param([AllowEmptyCollection()] [object[]] $Found = @())
    $removed = New-Object System.Collections.Generic.List[string]
    $failed = New-Object System.Collections.Generic.List[string]
    foreach ($f in $Found) {
        if ($f.Kind -eq 'staging') {
            Remove-Item -LiteralPath $f.Target -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $f.Target) { $failed.Add("$($f.Label) ($($f.Detail))") } else { $removed.Add("$($f.Label) ($($f.Detail))") }
            continue
        }
        if ($f.Kind -eq 'stage-volume') {
            # A killed run's `docker create` left a stopped container holding
            # the volume, and docker refuses to remove a volume in use. On the
            # host that kept one archive in the clear from 2026-11-27 on.
            $ps = Invoke-Docker -Arguments @('ps', '-a', '-q', '--filter', "volume=$($f.Target)")
            $ids = @($ps.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[0-9A-Za-z]+$' })
            if ($ids.Count) { $null = Invoke-Docker -Arguments (@('rm', '-f') + $ids) }
            $rm = Invoke-Docker -Arguments @('volume', 'rm', '-f', $f.Target)
            $pinned = if ($ids.Count) { "; and the $($ids.Count) stopped container(s) holding it: $($ids -join ', ')" } else { '' }
            if ($rm.ExitCode -eq 0) { $removed.Add("$($f.Label) ($($f.Detail)$pinned)") }
            else { $failed.Add("$($f.Label): $(($rm.Lines | Select-Object -Last 1))") }
        }
    }
    # The snapshot script unlinks its own file, inside the container; this
    # catches one from a run of the old shape, or from a backend that died
    # mid-snapshot.
    $sweep = @'
for f in /tmp/mykronos-backup-*; do
  [ -e "$f" ] || continue
  if rm -f "$f"; then echo "REMOVED $f"; else echo "FAILED $f"; fi
done
'@
    $r = Invoke-Docker -Arguments @('exec', '-i', $BackendContainer, 'sh', '-s') -InputText $sweep
    foreach ($l in $r.Lines) {
        if ($l.StartsWith('REMOVED ')) { $removed.Add("${BackendContainer}:$($l.Substring(8)) (a database snapshot, plaintext)") }
        elseif ($l.StartsWith('FAILED ')) { $failed.Add("${BackendContainer}:$($l.Substring(7)) (a database snapshot, plaintext)") }
    }
    if ($r.ExitCode -ne 0) { $failed.Add("${BackendContainer}:/tmp could not be checked (exit $($r.ExitCode)): $(($r.Lines | Select-Object -Last 1))") }
    return [pscustomobject]@{ Removed = $removed.ToArray(); Failed = $failed.ToArray() }
}

# ---------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------

$secrets = Get-BackupSecret -SecretPath $SecretPath
$keyProblem = $null
try { $null = Get-FernetKey -Key $secrets.EncryptionKey } catch { $keyProblem = "$($_.Exception.Message)" }

if (-not $ToolImage) {
    $r = Invoke-Docker -Arguments @('inspect', '--format', '{{.Config.Image}}', $BackendContainer)
    if ($r.ExitCode -eq 0 -and $r.Lines.Count -gt 0) { $ToolImage = $r.Lines[0].Trim() }
}

$tarRun = 'docker run --rm -i --log-driver none --network none --user 0:0 -v <volume>:/src:ro ' + $ToolImage + ' sh -s  (tar.gz on stdout -> encryptor; no file)'
$components = @(
    [ordered]@{ name = 'operational-db'; file = 'operational-db.sqlite'; source = "${BackendContainer}:/data/mykronos.db (sqlite online backup, in the running container)"; how = "docker exec -i $BackendContainer python - /tmp/<snapshot>.db  (unlinked in the container, then streamed on stdout -> encryptor)" }
    [ordered]@{ name = 'datalake'; file = 'datalake.tar.gz'; source = "volume $DataVolume, /datalake (read-only)"; how = $tarRun.Replace('<volume>', $DataVolume) + '  (_buffer first, *.tmp excluded)' }
    [ordered]@{ name = 'minio'; file = 'minio.tar.gz'; source = "volume $MinioVolume (read-only)"; how = $tarRun.Replace('<volume>', $MinioVolume) }
    [ordered]@{ name = 'vault-storage'; file = 'vault-storage.tar.gz'; source = "volume $VaultVolume (read-only; Vault's encrypted file storage only)"; how = $tarRun.Replace('<volume>', $VaultVolume) }
)
$offsiteTarget = if ($secrets.WriteSasUrl) { Get-SafeContainerUrl -SasUrl $secrets.WriteSasUrl } else { '' }

# Preflight: read-only checks, run in both modes.
$refusals = New-Object System.Collections.Generic.List[string]
if ($keyProblem) { $refusals.Add($keyProblem) }
$dv = Invoke-Docker -Arguments @('version', '--format', '{{.Server.Version}}')
if ($dv.ExitCode -ne 0) { $refusals.Add('docker is not reachable (is Docker Desktop running for this user?)') }
else {
    $running = Invoke-Docker -Arguments @('inspect', '--format', '{{.State.Running}}', $BackendContainer)
    if ($running.ExitCode -ne 0 -or ($running.Lines -join '').Trim() -ne 'true') { $refusals.Add("container $BackendContainer is not running - the database snapshot needs it") }
    foreach ($v in @($DataVolume, $MinioVolume, $VaultVolume)) {
        $vi = Invoke-Docker -Arguments @('volume', 'inspect', '--format', '{{.Name}}', $v)
        if ($vi.ExitCode -ne 0) { $refusals.Add("volume $v does not exist") }
    }
    if (-not $ToolImage) { $refusals.Add('no tool image: pass -ToolImage, or start the backend so its image can be used') }
}
$qualifier = try { Split-Path -Path $BackupRoot -Qualifier -ErrorAction Stop } catch { $null }
if ($qualifier) {
    $drive = Get-PSDrive -Name $qualifier.TrimEnd(':') -ErrorAction SilentlyContinue
    if ($drive -and $drive.Free -lt ([long]$MinFreeGB * 1GB)) {
        $refusals.Add(('{0} has {1:N1} GB free, below -MinFreeGB {2}' -f $qualifier, ($drive.Free / 1GB), $MinFreeGB))
    }
}

$existing = @(Get-LocalBackupSet -Root $BackupRoot)
$wouldPrune = Select-BackupsToPrune -Sets $existing -RetainDays $RetainDays -MinKeep $MinKeep

if ($DryRun) {
    Say '--- DRY RUN: nothing will be written ---'
    Say "set        : $BackupRoot\$(Get-SetName)"
    foreach ($c in $components) {
        Say ('component  : {0,-15} from {1}' -f $c.name, $c.source)
        Say ('             {0}' -f $c.how)
        Say ('             -> {0}{1} (HUBENC1, key fingerprint {2})' -f $c.file, (Get-EncryptedSuffix), $(if ($keyProblem) { 'n/a' } else { Get-KeyFingerprint -Key $secrets.EncryptionKey }))
    }
    foreach ($x in Get-BackupExclusion) { Say ('excluded   : {0,-15} {1}' -f $x.name, $x.reason) }
    if ($offsiteTarget) { Say "offsite    : $offsiteTarget/<set>/ (block blobs; the SAS signature is never printed)" }
    else { Say 'offsite    : NOT CONFIGURED - the run would exit 2 (local copy only)' }
    Say ("retention  : keep {0} day(s), never fewer than {1} successful set(s); would prune after an ok run: {2}" -f $RetainDays, $MinKeep, $(if ($wouldPrune.Count) { $wouldPrune -join ', ' } else { 'nothing' }))
    $leftovers = @(Find-BackupLeftover)
    foreach ($l in $leftovers) { Say ('leftover   : would remove {0} ({1})' -f $l.Label, $l.Detail) }
    if (-not $leftovers.Count) { Say 'leftover   : none on this host from a run that never finished' }
    Say "leftover   : ${BackendContainer}:/tmp/mykronos-backup-* is checked when the run starts (a dry run runs nothing in a container)"
    if ($refusals.Count) {
        foreach ($m in $refusals) { Say "WOULD REFUSE: $m" }
        Say '--- dry run complete: a real run would refuse ---'
        exit 1
    }
    Say '--- dry run complete: preflight passed ---'
    exit 0
}

# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------

# Encryption fails closed BEFORE anything is created: no key, no directory.
if ($keyProblem) {
    Write-BackupLog -Message "REFUSING TO RUN - $keyProblem"
    exit 1
}

New-Item -ItemType Directory -Force -Path (Join-Path $BackupRoot 'logs') | Out-Null
$script:LogPath = Join-Path $BackupRoot ('logs\backup-{0}.log' -f (Get-Date -Format 'yyyy-MM-dd'))

if ($refusals.Count) {
    foreach ($m in $refusals) { Say "REFUSING TO RUN - $m" }
    Say '--- complete, verdict failed (refused) ---'
    exit 1
}

$lockPath = Join-Path $BackupRoot '.lock'
try {
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
} catch {
    Say 'REFUSING TO RUN - another backup run holds the lock'
    exit 1
}

# Before anything is written: what an earlier run that never finished left.
$swept = Remove-BackupLeftover -Found @(Find-BackupLeftover)
foreach ($s in $swept.Removed) { Say "leftover removed: $s" }
foreach ($s in $swept.Failed) { Say "leftover NOT removed: $s" }
foreach ($old in @(Get-LocalBackupSet -Root $BackupRoot | Where-Object { -not $_.Finished })) {
    Say "set $($old.Name) never finished (no complete manifest): the run that wrote it was killed or crashed"
}

$createdLocal = Get-Date
$setName = Get-SetName -At $createdLocal
$setDir = Join-Path $BackupRoot $setName
New-Item -ItemType Directory -Force -Path $setDir | Out-Null
$key = $secrets.EncryptionKey

$manifest = [ordered]@{
    schema          = 1
    name            = $setName
    created_utc     = $createdLocal.ToUniversalTime().ToString('o')
    completed_utc   = $null
    host            = $env:COMPUTERNAME
    encryption      = [ordered]@{ format = 'HUBENC1'; key_fingerprint = (Get-KeyFingerprint -Key $key) }
    tool_image      = $ToolImage
    components      = @()
    excluded        = @(Get-BackupExclusion)
    offsite         = [ordered]@{ status = $(if ($secrets.WriteSasUrl) { 'pending' } else { 'not-configured' }); container_url = $offsiteTarget; prefix = $setName; uploaded = @(); failed = @(); sas_expires_utc = $null }
    retention       = [ordered]@{ retain_days = $RetainDays; min_keep = $MinKeep; pruned = @() }
    # TheHub #63504: plaintext an earlier, killed run left, removed before
    # this run wrote anything. One that could not be removed is an error.
    leftovers_removed = @($swept.Removed)
    success         = $false
    verdict         = 'pending'
    errors          = @($swept.Failed | ForEach-Object { "leftover plaintext could not be removed: $_" })
    warnings        = @()
}
if ($secrets.WriteSasUrl) {
    $exp = Get-SasExpiry -SasUrl $secrets.WriteSasUrl
    if ($exp) { $manifest.offsite.sas_expires_utc = $exp.ToString('o') }
}

function Set-EncryptedRecord {
    <# Fill a component's record from its finished archive and what the encryptor saw. #>
    param($Record, [string] $Path, $Encrypted)
    $Record.file = Split-Path -Leaf $Path
    $Record.bytes = (Get-Item -LiteralPath $Path).Length
    $Record.sha256 = Get-FileSha256 -Path $Path
    $Record.plaintext_bytes = $Encrypted.PlaintextBytes
    $Record.plaintext_sha256 = $Encrypted.PlaintextSha256
}

function Remove-ComponentArchive {
    <# A component that failed keeps no archive, finished or partial: it must not pass for one that worked. #>
    param([string] $Path)
    foreach ($p in @($Path, "$Path.partial")) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
}

function Get-NewComponentRecord {
    param([string] $Name, [string] $Source)
    return [ordered]@{
        name = $Name; status = 'failed'; source = $Source; file = $null; bytes = 0; sha256 = $null
        plaintext_bytes = 0; plaintext_sha256 = $null; detail = [ordered]@{}; warnings = @(); error = $null; seconds = 0
    }
}

# Runs inside the backend. Its stdout carries the snapshot's bytes and nothing
# else, so the first thing it does is keep a handle on stdout and point fd 1
# at stderr: nothing imported or logged can write into the archive. RESULT
# goes to stderr. The snapshot is written 0600 and unlinked before its first
# byte is sent; from then it has no name, and the kernel frees it when this
# process ends, however it ends. The process runs in the container, so a kill
# of the script that started it (Task Scheduler's time limit) does not stop
# it, and its `finally` still runs.
$sqliteSnapshot = @'
import json, os, sqlite3, sys
data = os.fdopen(os.dup(1), "wb")
os.dup2(2, 1)
sys.stdout = sys.stderr
os.umask(0o077)
snap = sys.argv[1]
def result(d):
    sys.stderr.write("RESULT " + json.dumps(d) + "\n")
    sys.stderr.flush()
try:
    from mykronos.config import get_settings
    url = get_settings().database_url
    if not url.startswith("sqlite:///"):
        result({"error": "database_url is not sqlite (scheme %s); this chain snapshots sqlite only" % url.split(":", 1)[0]})
        sys.exit(3)
    src_path = url[len("sqlite:///"):]
    src = sqlite3.connect("file:%s?mode=ro" % src_path, uri=True)
    dst = sqlite3.connect(snap)
    src.backup(dst)
    src.close()
    dst.execute("PRAGMA journal_mode=DELETE")
    ok = dst.execute("PRAGMA integrity_check").fetchone()[0]
    names = [r[0] for r in dst.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    counts = {n: dst.execute('SELECT count(*) FROM "%s"' % n.replace('"', '""')).fetchone()[0] for n in names}
    dst.close()
    result({"source": src_path, "integrity": ok, "tables": counts, "bytes": os.path.getsize(snap)})
    if ok != "ok":
        sys.exit(4)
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

function Backup-OperationalDb {
    $rec = Get-NewComponentRecord -Name 'operational-db' -Source "${BackendContainer}:/data/mykronos.db"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $inContainer = "/tmp/mykronos-backup-$setName.db"
    $dest = Join-Path $setDir ('operational-db.sqlite' + (Get-EncryptedSuffix))
    try {
        $r = Protect-CommandOutput -FilePath (Get-DockerExe) -ArgumentList @('exec', '-i', $BackendContainer, 'python', '-', $inContainer) -InputText $sqliteSnapshot -Destination $dest -Key $key
        $line = $r.ErrorLines | Where-Object { $_.StartsWith('RESULT ') } | Select-Object -Last 1
        if (-not $line) { throw "snapshot produced no result (exit $($r.ExitCode)): $(($r.ErrorLines | Select-Object -Last 3) -join ' | ')" }
        $res = $line.Substring(7) | ConvertFrom-Json
        if ($res.PSObject.Properties['error']) { throw $res.error }
        if ($r.ExitCode -ne 0) { throw "snapshot exited $($r.ExitCode): $(($r.ErrorLines | Select-Object -Last 2) -join ' | ')" }
        if ($res.integrity -ne 'ok') { throw "integrity_check on the snapshot returned '$($res.integrity)'" }
        if ($r.Encrypted.PlaintextBytes -le 0) { throw 'the snapshot streamed no bytes' }
        if ($res.PSObject.Properties['bytes'] -and [long]$res.bytes -ne $r.Encrypted.PlaintextBytes) {
            throw "the snapshot is $($res.bytes) bytes in the container but $($r.Encrypted.PlaintextBytes) arrived"
        }
        $rec.source = "${BackendContainer}:$($res.source)"
        $rec.detail = [ordered]@{ integrity = $res.integrity; tables = $res.tables }
        Set-EncryptedRecord -Record $rec -Path $dest -Encrypted $r.Encrypted
        $rec.status = 'ok'
    } catch {
        $rec.error = "$($_.Exception.Message)"
        Remove-ComponentArchive -Path $dest
    } finally {
        # The snapshot script has already unlinked its file; this is the
        # second lock on that door, for a script that died before it could.
        $null = Invoke-Docker -Arguments @('exec', $BackendContainer, 'rm', '-f', $inContainer)
        $rec.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    }
    return $rec
}

function Backup-Volume {
    <#
        tar.gz one volume (or a subdirectory of it) through a throwaway,
        network-less container with the volume mounted read-only, and encrypt
        the archive as it comes out on stdout (TheHub #63504).
        GNU tar exit 1 means "a file changed while being read": recorded as a
        warning, not a failure. 2 or more is a failure.
    #>
    param(
        [string] $Name, [string] $Volume, [string] $SubPath = '', [string] $First = '',
        [string[]] $Exclude = @(), [string] $CountPattern = '', [string] $CountLabel = 'entries_matching'
    )
    $src = if ($SubPath) { "/src/$SubPath" } else { '/src' }
    $rec = Get-NewComponentRecord -Name $Name -Source ("volume $Volume" + $(if ($SubPath) { ":/$SubPath" } else { '' }))
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $dest = Join-Path $setDir ("$Name.tar.gz" + (Get-EncryptedSuffix))
    $excl = ($Exclude | ForEach-Object { "--exclude='$_'" }) -join ' '
    $countCmd = if ($CountPattern) { "grep -cE '$CountPattern' /tmp/list || true" } else { 'echo 0' }
    # stdout carries the archive and nothing else; every other line goes to
    # stderr. -v lists each member into /tmp/list (--index-file), so the
    # archive is never re-read to count it. /tmp/list and /tmp/err hold file
    # names, not data, and go with the container (--rm).
    $sh = @"
cd '$src' 2>/dev/null || { echo 'RESULT missing-source' >&2; exit 3; }
set --
if [ -n '$First' ] && [ -e '$First' ]; then set -- '$First'; fi
for f in `$(ls -A); do [ "`$f" = '$First' ] || set -- "`$@" "`$f"; done
[ `$# -gt 0 ] || { echo 'RESULT empty-source' >&2; exit 4; }
tar -czv --index-file=/tmp/list -f - $excl "`$@" 2>/tmp/err
rc=`$?
head -n 10 /tmp/err | sed 's/^/TARMSG /' >&2
echo "TAR_RC `$rc" >&2
echo "ENTRIES `$(wc -l < /tmp/list)" >&2
echo "COUNT `$($countCmd)" >&2
"@
    # The archive leaves over the Docker API's attach stream, never through
    # a Windows bind mount: on 2026-10-22/23, with the host short of memory,
    # tar through a bind mount failed ("gzip: stdout: Cannot allocate
    # memory"). Until #63504 it went into a scratch volume and out with
    # `docker cp`; both copies were plaintext on disk, and a kill left both.
    # --log-driver none: a container's stdout is otherwise also written to
    # its log file, which would be the archive, in the clear, on disk.
    try {
        $r = Protect-CommandOutput -FilePath (Get-DockerExe) -ArgumentList @('run', '--rm', '-i', '--log-driver', 'none', '--network', 'none', '--user', '0:0', '-v', "${Volume}:/src:ro", $ToolImage, 'sh', '-s') -InputText $sh -Destination $dest -Key $key
        $lines = @($r.ErrorLines)
        $result = $lines | Where-Object { $_.StartsWith('RESULT ') } | Select-Object -Last 1
        if ($result) { throw "source $($result.Substring(7)) ($src in $Volume)" }
        $rcLine = $lines | Where-Object { $_.StartsWith('TAR_RC ') } | Select-Object -Last 1
        if (-not $rcLine) { throw "tar container produced no result (exit $($r.ExitCode)): $(($lines | Select-Object -Last 3) -join ' | ')" }
        $rc = [int]$rcLine.Substring(7)
        $msgs = @($lines | Where-Object { $_.StartsWith('TARMSG ') } | ForEach-Object { $_.Substring(7) })
        if ($rc -ge 2) { throw "tar exited ${rc}: $($msgs -join ' | ')" }
        if ($rc -eq 1) { $rec.warnings = @("tar: files changed while being read (taken live): $(($msgs | Select-Object -First 3) -join ' | ')") }
        $entries = [long](($lines | Where-Object { $_.StartsWith('ENTRIES ') } | Select-Object -Last 1).Substring(8).Trim())
        $count = [long](($lines | Where-Object { $_.StartsWith('COUNT ') } | Select-Object -Last 1).Substring(6).Trim())
        if ($entries -le 0) { throw 'the archive lists no entries' }
        if ($r.Encrypted.PlaintextBytes -le 0) { throw 'the archive streamed no bytes' }
        $rec.detail = [ordered]@{ entries = $entries; $CountLabel = $count }
        Set-EncryptedRecord -Record $rec -Path $dest -Encrypted $r.Encrypted
        $rec.status = 'ok'
    } catch {
        $rec.error = "$($_.Exception.Message)"
        Remove-ComponentArchive -Path $dest
    } finally {
        $rec.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    }
    return $rec
}

Say "--- mykronos backup start: $setName ---"
$recs = @()
$recs += Backup-OperationalDb
$recs += Backup-Volume -Name 'datalake' -Volume $DataVolume -SubPath 'datalake' -First '_buffer' -Exclude @('*.tmp') -CountPattern '\.parquet$' -CountLabel 'parquet_files'
$recs += Backup-Volume -Name 'minio' -Volume $MinioVolume -CountPattern '/xl\.meta$' -CountLabel 'objects'
$recs += Backup-Volume -Name 'vault-storage' -Volume $VaultVolume -CountPattern '^(core|logical|sys)/$' -CountLabel 'top_level_dirs'
foreach ($rec in $recs) {
    if ($rec.status -eq 'ok') { Say ('ok      {0,-15} {1,14:N0} bytes  {2}  {3}s' -f $rec.name, $rec.bytes, $rec.sha256.Substring(0, 12), $rec.seconds) }
    else { Say ('FAILED  {0,-15} {1}' -f $rec.name, $rec.error) }
    foreach ($w in $rec.warnings) { Say ('warning {0,-15} {1}' -f $rec.name, $w) }
}
$manifest.components = $recs

# Written now, before the upload, so a crash mid-transfer leaves a readable
# record -- whose offsite status says `pending`, which the verdict treats as a
# failure rather than as "predates offsite tracking", and which the drill reads
# as a set still in progress until it is older than the create time limit.
$manifestPath = Join-Path $setDir 'manifest.json'
Write-ManifestFile -Manifest $manifest -Path $manifestPath

if ($secrets.WriteSasUrl) {
    $uploaded = @(); $failedUploads = @()
    foreach ($rec in @($recs | Where-Object { $_.status -eq 'ok' })) {
        $blob = "$setName/$($rec.file)"
        try {
            Send-BlobFile -SasUrl $secrets.WriteSasUrl -BlobName $blob -Path (Join-Path $setDir $rec.file)
            $uploaded += $rec.file
            Say "offsite ok      $blob"
        } catch {
            $failedUploads += $rec.file
            Say "offsite FAILED  $blob - $($_.Exception.Message)"
        }
    }
    $manifest.offsite.uploaded = $uploaded
    $manifest.offsite.failed = $failedUploads
    $manifest.offsite.status = if ($failedUploads.Count -eq 0 -and $uploaded.Count -gt 0) { 'ok' } else { 'failed' }
} else {
    Say 'offsite NOT CONFIGURED - no upload SAS; this set exists on this host only'
}

$judged = Get-BackupVerdict -Manifest ([pscustomobject]$manifest | ConvertTo-Json -Depth 8 | ConvertFrom-Json)
$manifest.verdict = $judged.Verdict
$manifest.success = ($judged.Verdict -ne 'failed')
$manifest.errors = @($judged.Errors)
$manifest.warnings = @($judged.Warnings)
$manifest.completed_utc = (Get-Date).ToUniversalTime().ToString('o')

# Prune only after a fully good run: a reaper must never outlive its producer.
if ($judged.Verdict -eq 'ok') {
    $sets = @(Get-LocalBackupSet -Root $BackupRoot)
    $toPrune = Select-BackupsToPrune -Sets $sets -RetainDays $RetainDays -MinKeep $MinKeep
    foreach ($n in $toPrune) {
        if ($n -eq $setName) { continue }
        Remove-Item -LiteralPath (Join-Path $BackupRoot $n) -Recurse -Force -ErrorAction SilentlyContinue
        Say "pruned  $n"
    }
    $manifest.retention.pruned = @($toPrune | Where-Object { $_ -ne $setName })
}

Write-ManifestFile -Manifest $manifest -Path $manifestPath
if ($secrets.WriteSasUrl) {
    try { Send-BlobFile -SasUrl $secrets.WriteSasUrl -BlobName "$setName/manifest.json" -Path $manifestPath }
    catch { Say "offsite FAILED  $setName/manifest.json - $($_.Exception.Message)" }
}

Get-ChildItem -LiteralPath (Join-Path $BackupRoot 'logs') -Filter 'backup-*.log' -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } |
    Remove-Item -Force -ErrorAction SilentlyContinue

foreach ($w in $judged.Warnings) { Say "warning $w" }
foreach ($e in $judged.Errors) { Say "error   $e" }
Say "--- complete, verdict $($judged.Verdict) ---"
$lock.Dispose()
Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
exit (Get-VerdictExitCode -Verdict $judged.Verdict)
