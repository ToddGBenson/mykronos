# Backup and restore

Added 2026-10-18 (TheHub #60842). Before this, Mykronos had no backup of
anything: the operational database, the lake, MinIO and Vault's storage each
lived in exactly one Docker volume on one host.

The approach is TheHub's (`TheHub-main/docs/runbooks/backup-and-restore.md`):
create at 03:00, verify at 04:00, encrypt with TheHub's `HUBENC1` format, copy
to the same Azure storage account in a container of its own, and prove the
backup by restoring it, not by looking at it.

## The chain

| Stage | What | When |
|---|---|---|
| Create | `deploy/backup/Backup-MyKronos.ps1`, task "Mykronos Backup (create)" | 03:00 daily, stopped after 6 h |
| Verify | `deploy/backup/Test-MyKronosRestore.ps1`, task "Mykronos Backup (verify)" | 04:00 daily, stopped after 4 h |
| Offsite | same run as create; block blobs under `mykronos-backups/<set>/` | per backup |
| Local prune | same run as create, only after a fully good run | per backup |
| Offsite expiry | an Azure lifecycle rule on the container (the SAS cannot delete) | Azure |

A set is `<backup root>\mykronos_<yyyyMMdd>_<HHmmss>\` holding one encrypted
file per component and a plaintext `manifest.json`. The default backup root is
`%USERPROFILE%\Backups\mykronos`; logs are in its `logs\`.

## What is backed up

| Component | Source | How |
|---|---|---|
| `operational-db` | `/data/mykronos.db` in `mykronos-backend` (SQLite, WAL) | SQLite's online backup API, run **inside the running backend** with `docker exec`, then `integrity_check` and per-table row counts. Never a file copy: a copy of a WAL database taken mid-write is a torn database. |
| `datalake` | volume `mykronos_mykronos-data`, `/datalake` | `tar.gz` through a throwaway container, volume mounted **read-only**, `--network none`. `_buffer` is archived first and `*.tmp` is skipped (below). |
| `minio` | volume `mykronos-concourse_minio-data` | same, whole volume |
| `vault-storage` | volume `mykronos-concourse_vault-data` (`/vault/file`) | same. This is Vault's storage, which Vault itself keeps encrypted. |

The live database is `sqlite:////data/mykronos.db` (checked 2026-10-18). If
`MYKRONOS_DATABASE_URL` is ever pointed at Postgres, the snapshot refuses and
the run fails, rather than quietly backing up the wrong thing.

**Consistency.** The database snapshot is transactionally consistent. The
volume tars are taken live. The lake writes each Parquet file to `.tmp` and
renames it (`lake/compaction.py`), so a tar sees whole files. Archiving the
buffer first means a compaction that runs mid-tar can duplicate buffered rows
into the archive but cannot drop them. MinIO objects written during the tar
can be torn; at 03:00 that window is normally empty. GNU tar's "file changed
as we read it" is recorded as a warning in the manifest, not a failure.

## What is not, and why

Written into every manifest under `excluded`, so the answer travels with the
backup.

| Not backed up | Why |
|---|---|
| Registry (`mykronos-concourse_registry-data`) | 83 GB measured 2026-10-18, about 20x everything else together, and every image in it is rebuilt from source by the pipelines. After a loss, a deploy that pulls a pinned digest fails until that image is rebuilt and pushed. |
| Concourse database | Pipelines are set from `deploy/concourse/pipelines` in this repo. Build history and resource versions regenerate. The secrets pipelines use are in Vault, which is backed up. |
| Concourse worker volumes, Trivy cache | Caches. |
| **Vault's unseal key and root token** | `deploy/concourse/vault/init.json`, a file in the checkout. **Never** copied by this chain: a backup holding both the sealed storage and the key that opens it protects nothing. Restoring `vault-storage` needs that key, so keep `init.json` somewhere off this host yourself (#60836). Without it, a restored Vault stays sealed for ever. |

## Encryption

Each component file is `HUBENC1`, byte-for-byte TheHub's format
(`TheHub-main/backend/services/backup_encryption.py`): Fernet frames plus a
sealed header carrying the plaintext length and SHA-256, so a truncated file is
refused rather than restored as a short prefix. `backend/tests/test_backup_scripts.py`
round-trips archives with Python's Fernet in both directions, so TheHub's
decrypt opens these archives and this one opens TheHub's.

`manifest.json` is not encrypted, as in TheHub: it lists file names, sizes and
hashes so a run's outcome can be read without the key. The data is in the
payload.

**The key.** A Fernet key (url-safe base64 of 32 bytes). Nothing in this chain
mints one. Use a key of its own rather than TheHub's, so that one key leaking
or being rotated does not touch the other estate; store it where TheHub's is
stored, which is not this host and not the Azure account the backups go to.
Losing it loses every archive written under it. After a rotation, keep the old
key until the last set written with it has expired locally and in Azure; each
manifest records `encryption.key_fingerprint` so you can tell which key a set
needs.

**It fails closed.** No key, or a malformed one, and the create task refuses
before it snapshots anything and creates no set directory.

## Exit codes and what to do

Create (`Backup-MyKronos.ps1`), last log line `--- complete, verdict <v> ---`:

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | ok | all four components captured, encrypted, hashed; offsite copy landed; old sets pruned |
| 1 | failed | a component or the upload failed, the run refused to start, or plaintext an earlier killed run left could not be removed (`leftover NOT removed:`). Read the log. Nothing is pruned. |
| 2 | degraded | the local set is complete but no upload SAS is configured: one copy, in the same room as its source |

Verify (`Test-MyKronosRestore.ps1`), last line `--- drill complete, verdict <v> ---`;
the per-check results are also written as `drill-<stamp>.json` in the set:

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | pass | the newest good set is under 36 h old and every component restored and checked out |
| 1 | fail | a real defect: a hash mismatch, a file that will not decrypt, a key table empty, a Parquet file DuckDB cannot read, Vault reading the storage as uninitialised, a file missing from Azure, a newer set that failed or never finished -- or no usable backup at all |
| 2 | inconclusive | the drill could not run (Docker not reachable, an image missing). Says nothing about the backup. |

Sets newer than the one drilled get a `newest-set` check each:

| The set | `newest-set` | Why |
|---|---|---|
| no `manifest.json`, or one still `pending`; the newest set; and a create run holds `<backup root>\.lock` | skip: "still being written" | that run is writing it: on a slow night it is, at 04:00 |
| the same, but no run holds the lock, or it is not the newest set | fail: "never finished", that night, however young it is | the run that wrote it is dead: killed or crashed |
| a finished manifest that records a failure | fail: "did not succeed" | |

**How the drill knows a run is alive.** The create holds `<backup
root>\.lock` open with no sharing from just before it makes its set until
it exits, and Windows closes it when the process dies, however it dies. So
the drill asks the lock, not the set's age: a create that crashed ten
minutes in is reported the same night, not a day later. It looks only when
an unfinished set exists, by opening the file for an instant without
taking it, and never creates it; a create that starts in that instant
waits up to 10 s for the lock (and logs that it is waiting) instead of
refusing. A run writes only its own set, which it makes right after it
takes the lock, so only the newest set can be in progress: an older
unfinished set is dead even while a newer run holds the lock.

And a set OLDER than the one drilled that never finished, while it is under
36 h old (`-MaxAgeHours`), fails `unfinished-set`: a create killed after the
04:00 drill looked is named by the next night's drill, even if that night's
run has finished by then.

Before TheHub #63504 the first row was a fail. That is the `newest-set FAIL`
of 2026-12-13, 12-19 and 12-20: each drill read a set its create run was
still writing.

Residual edges, both seconds wide. A create that starts between the drill's
look at the lock and its second read of the sets reads as never finished: a
false fail, never a false skip. And if the newest unfinished set is a dead
run's and a new run takes the lock in the instant before it makes its own
set folder, the dead set reads as in progress that once; the next drill
names it as `unfinished-set` if it is still under 36 h old.

What the drill checks: each file's size and SHA-256 against the manifest; each
decrypts with this host's key; the SQLite snapshot passes `integrity_check`,
its row counts equal the ones recorded at backup time, and `repo_onboardings`,
`audit_log`, `capability_configs` and `ingestion_tokens` are not empty; the
lake untars into a throwaway volume and DuckDB reads every Parquet file, with
the count matching the manifest; MinIO's `format.json` parses and its object
count matches; a throwaway Vault (`--network none`) started on the restored
storage reports `initialized: true, sealed: true` -- it is never unsealed;
and, when a read SAS is configured, every file of the set is in Azure at the
same size. Everything it creates is named `mykronos-drill-*` and removed.

## A run that is killed

Added for TheHub #63504. On 2026-12-20 both tasks ran past their limits
(then 3 h and 2 h) on a loaded host, and Task Scheduler stopped them. It
stops a task with TerminateProcess (event 329 in
`Microsoft-Windows-TaskScheduler/Operational`, action return code
2147943691, 0x8007042B): the script gets no warning and runs no `finally`
block, so cleanup that lives in the script cannot be what keeps plaintext
off the disk. `deploy/backup/tests/BackupLeftovers.Tests.ps1` shows it: a
pwsh process killed that way never runs its `finally`.

Those kills, and earlier ones, left plaintext in three places:

- the create's `<set>\.staging\datalake.tar.gz`, 666 MB;
- the scratch volume `mykronos-backup-stage-datalake`, which held the same
  archive. The copy-out's `docker create` leaves a stopped container that
  holds the volume, so a killed run's container kept every later run's
  `volume rm` from working: the volume had held the newest archive, in the
  clear, since an earlier killed run on 2026-11-27;
- the drill's scratch `.drill-<stamp>\operational-db.sqlite`, decrypted,
  from the drill killed the same night, and one from 2026-11-27.

**What the create does now.** No plaintext file exists on this host or in
a Docker volume at any point (the database snapshot in the backend's `/tmp`
is the one exception, below). Each component leaves its container on
stdout (`docker run --rm -i --log-driver none ... sh -s`, or `docker exec
-i ... python -`) and goes straight into the HUBENC1 encryptor
(`Protect-CommandOutput`, `Protect-BackupStream` in `MyKronosBackup.psm1`).
The header, which carries the plaintext's size and SHA-256, is written
last, over a placeholder of the same length, and the file is named
`<component>.hubenc.partial` until the stream has been checked (below). A
kill leaves that `.partial`: ciphertext under a placeholder header, which
`Unprotect-BackupFile` and TheHub's reader refuse.
`--log-driver none` matters: otherwise a container's stdout, which is the
archive, is also written to its log file on disk.

**A stream is checked before it is named.** A stream that ended is not yet
a stream that ended well: a container that died part-way ends its stdout
cleanly too. So the encryptor leaves the archive unsealed (placeholder
header, `.partial` name) and the create seals and names it
(`Complete-BackupStream`) only after it has checked the container's exit
code and result lines, and the container's own byte count and SHA-256 of
every byte it wrote to stdout (the `STREAM` line: `tee` into `sha256sum`
and `wc` in the tar containers, `hashlib` in the database snapshot), which
must equal what the encryptor received (`Assert-StreamDigest`). A mismatch,
or no `STREAM` line, fails that component and removes its `.partial`. This
check runs on every component, every night: until it existed, the tar
streams' only end-to-end check was the drill's untar.

**The database snapshot** is the one plaintext copy outside a process's
memory, in the backend container's `/tmp` (mode 0600; the container's
writable layer, not tmpfs). It has a name from the start of SQLite's backup
until the integrity check and the per-table counts are done, which is
minutes on a loaded night: the whole database stage took 184 s on
2026-12-19 and 28 min on 12-20. Then the snapshot script unlinks it, inside
the container, before it sends a byte. Whether that still happens if the
create script is killed during that window depends on whether the Docker
engine stops a `docker exec` process when its client goes: if it does not,
the script's own unlink and `finally` run; if it does, the file stays by
name until the next run's sweep removes it. That is unproven until
`deploy/backup/tests/Measure-RealEngine.ps1` (item 6) has run on the real
engine.

**Leftovers.** Each create run, once it holds the lock and before it writes
anything, removes what an earlier run that never finished left: any
`<set>\.staging`, any `mykronos-backup-stage-*` volume with the stopped
containers that hold it, and any `/tmp/mykronos-backup-*` in the backend.
Each removal is a `leftover removed:` log line and an entry in the new
manifest's `leftovers_removed`. One that cannot be removed is logged as
`leftover NOT removed:` and fails the run (exit 1). The dry run lists them
and removes nothing. Each drill does the same for its own kind, if older
than the verify limit (a younger one may be a drill still running):
`.drill-<stamp>` directories, `mykronos-drill-<stamp>-*` volumes and
containers. A stale volume goes with every container that holds it, named
or not: a drill killed during its `docker cp` leaves the copy-in's unnamed
`docker create` container holding the volume, and docker will not remove a
volume in use.

**What is still exposed.** The drill must decrypt to restore. Its scratch
directory holds the decrypted archives while it runs, so a drill killed
mid-run leaves them on disk until the next drill removes them, about a day
later. Streaming the drill's decrypt into its containers would close that;
it is a change to the drill's restore steps, and a separate story.

**Is a killed run visible?** Not by itself. Nothing reads Task Scheduler's
`LastTaskResult` (267014, "terminated") or its event 329, and the create
log just stops: no `--- complete` line. The drill is the only reader: a
set with no complete manifest that no live run holds the lock for is
`newest-set` or `unfinished-set FAIL ... never finished`. A create that
dies before 04:00 is named by that morning's drill; one killed later, by
the next night's. Nothing reads the drill's verdict automatically either:
its exit code goes to Task Scheduler too.

## Time limits

Set in `Get-BackupTaskLimit` (`MyKronosBackup.psm1`), which
`Register-MyKronosBackupTasks.ps1` and the drill both read. Measured for
TheHub #63504 from the logs in `<backup root>\logs` and the task history,
in minutes from the task's start (03:00 for create, 04:00 for verify):

| | Create | Verify |
|---|---|---|
| 2026-12-01 to 12-10, before the host was loaded | 15 to 19 (27 once) | 1 to 8 |
| last 7 finished runs before the kill | 12-13 to 12-19: 76.7, 50.0, 46.5, 45.2, 50.5, 48.4, **96.5** | 12-13 to 12-19: 14.2, 17.8, 14.7, 41.5, 27.2, 16.4, **42.5** |
| 2026-12-20 | killed at 180. Startup and preflight alone took 38 (the set is named 03:38); the database 28; the datalake gzip 67; it was still copying the archive out and encrypting it 47 min later | killed at 120. It started work 18 min late, decrypting the database took 22 (about 10 s on 12-15), and the database check never answered |
| new limit | **6 h** | **4 h** |

Create, 6 h: 3.7 times the slowest finished run of those 7 nights, and
above what 12-20 would have needed on the old pipeline: 180 min had passed
with the datalake unfinished, and minio (12.5) and the upload (19) took 31
more on 12-19 alone, so at least 3.5 h, and 4 h or more at 12-20's pace.
The new pipeline also drops the step 12-20 was stuck in: the copy-out of
the plaintext archive and the two passes over it (hash, then encrypt).
Verify, 4 h: 5.6 times its slowest finished run, and twice the limit a
drill overran under 12-20's load.

The drill does not use the create limit to decide whether a set is still
being written; it asks the lock (above). The limit only bounds how long a
hung run can hold it.

**A registered task keeps the limit it was registered with.** Changing the
numbers here reaches the tasks only when `Register-MyKronosBackupTasks.ps1`
is run again (it asks for the Windows password). And the tasks run the
scripts from the checkout they were registered from: a merged change is
live once that checkout is updated.

## Operator setup, once

1. **Generate the key off this host** and store it where TheHub's backup key
   lives:

       python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

2. **Create the container and two SAS URLs** in TheHub's storage account
   (`thehubstorage2026`). The container is separate from `thehub-files` on
   purpose: TheHub's blob lifecycle sweep works on `thehub-files` and must
   never be pointed here. With the account key in `AZURE_STORAGE_KEY` (Azure
   portal, Storage account, Access keys; never on a command line):

       az storage container create --account-name thehubstorage2026 -n mykronos-backups
       az storage container generate-sas --account-name thehubstorage2026 -n mykronos-backups --permissions cw --expiry 2027-10-18 --https-only -o tsv
       az storage container generate-sas --account-name thehubstorage2026 -n mykronos-backups --permissions rl --expiry 2027-10-18 --https-only -o tsv

   Each SAS URL is `https://thehubstorage2026.blob.core.windows.net/mykronos-backups?<token>`.
   The upload SAS is create+write only: it cannot read, list or delete, so a
   stolen copy cannot destroy the offsite backups. The create task warns
   (in its log and the manifest) once the upload SAS is within 14 days of
   expiry.

3. **Expiry in Azure.** Portal, Storage account, Lifecycle management, add a
   rule: blob prefix `mykronos-backups/`, delete base blobs older than 90
   days (or what you choose). The scripts never delete from Azure.

4. **Store the secrets for your Windows user** (masked prompts; DPAPI, so only
   you on this machine can read them back):

       pwsh -File deploy\backup\Register-MyKronosBackupTasks.ps1 -SetSecrets

5. **Dry runs** -- print the plan and the preflight, write nothing:

       pwsh -File deploy\backup\Backup-MyKronos.ps1 -DryRun
       pwsh -File deploy\backup\Test-MyKronosRestore.ps1 -DryRun

6. **First real run, then the drill, by hand:**

       pwsh -File deploy\backup\Backup-MyKronos.ps1        # expect verdict ok, exit 0
       pwsh -File deploy\backup\Test-MyKronosRestore.ps1   # expect verdict pass
       pwsh -File deploy\backup\Test-MyKronosRestore.ps1 -Source Azure

   The `-Source Azure` drill pulls the set back down and restores it: until
   that has passed once, the offsite copy is a hypothesis.

7. **Register the two tasks** (prompts for your Windows password: the tasks
   run with LogonType Password, because an S4U task cannot read DPAPI secrets).
   Run this again whenever the time limits change (above):

       pwsh -File deploy\backup\Register-MyKronosBackupTasks.ps1 -WhatIf
       pwsh -File deploy\backup\Register-MyKronosBackupTasks.ps1

   Docker Desktop must be running for your user at 03:00 and 04:00; when it is
   not, create exits 1 and the drill exits 2, both saying so.

## Restoring for real

Stop the stack first; restoring writes the live volumes, which no scheduled
script ever does.

    # 1. Get the set (local, or from Azure into an empty folder) and decrypt each file
    Import-Module .\deploy\backup\MyKronosBackup.psm1
    $key = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText
    Get-ChildItem <set>\*.hubenc | ForEach-Object {
      Unprotect-BackupFile -Path $_.FullName -Destination ($_.FullName -replace '\.hubenc$','') -Key $key
    }

    # 2. With the stack down, load each volume (example: the lake)
    docker run --rm -v mykronos_mykronos-data:/dst -v <set>:/src:ro mykronos-backend:latest sh -c "rm -rf /dst/datalake && mkdir /dst/datalake && tar -xzf /src/datalake.tar.gz -C /dst/datalake && chown -R 10001:10001 /dst/datalake"

The database goes back as a file: copy `operational-db.sqlite` to
`/data/mykronos.db` in the same volume, removing any `mykronos.db-wal` and
`mykronos.db-shm` beside it, owned by uid 10001. MinIO and Vault each restore
by untarring into their emptied volume. Vault then comes up sealed; unseal it
with `deploy/concourse/vault-unseal.ps1` and the `init.json` you kept.

`Unprotect-BackupFile` refuses a truncated file or a wrong key and leaves no
output, so a bad archive can never half-load a volume.
