<#
.SYNOPSIS
    Apply the personal-soc pipeline, running that repo's PowerShell helpers here.

.DESCRIPTION
    personal-soc is public, so there is no installation token to mint and
    nothing in this pipeline expires - unlike set-thehub-pipeline.ps1, which
    has to be re-run every hour. The only credential read is the local
    Concourse login from .env.

    The variables supplied are facts about this house rather than about the
    pipeline - the timezone the weekly triggers fire in, the MinIO bucket the
    Windows scan publishes into, and how stale a scan may get before that is
    itself a finding. The default for each matches this host.

.PARAMETER AllowPipelineFromAnyBranch
    Apply pipelines\personal-soc.yml as this working tree holds it - whatever
    branch that is, and including edits that are in no commit - instead of
    reading it out of the `main` commit. For trying a pipeline change before
    it is merged.

    It announces itself in red on every run, naming the branch and the SHA,
    because the failure this guards against is not "somebody applied from a
    branch". It is "somebody applied from a branch and nothing said so".

.NOTES
    ASCII only - see setup.ps1 for why.

    This pipeline does not scan the network. Invoke-WeeklyNetworkScan needs
    the Windows ARP table and netsh, and a Concourse task on the Linux worker
    has neither - an nmap sweep from there reports all 256 addresses of the
    /24 as up. The scan stays in its Scheduled Task; publish-netassess-run.ps1
    hands the result to MinIO, and netassess-ingest is what judges it.

    So -LanCidr is gone: nothing here scans a CIDR any more.
#>

[CmdletBinding()]
param(
    [string]$Target = "mykronos",
    [string]$Pipeline = "personal-soc",
    # Empty: the shared setting (Get-ConcourseEndpoint in ..\OperatorEndpoint.ps1,
    # TheHub #63313), today's loopback address by default.
    [string]$Concourse = "",
    # The CA fly verifies an https Concourse against (fly login --ca-cert).
    # Empty: the setting's, with the setting's URL.
    [string]$CaCert = "",
    [string]$TimeZone = "America/Phoenix",
    [string]$NetassessBucket = "netassess-runs",
    [string]$MonitorBucket = "personal-monitor-runs",
    [string]$SkillsBucket = "personal-soc-releases",
    # Five, not the fifteen TheHub allows: this unpacks a zip rather than
    # pulling an image and restarting a stack, and the installer polls every
    # five minutes, so a run that has not landed inside this window is a
    # poller that is not running rather than one that is being slow.
    [int]$SkillsInstallTimeoutMinutes = 8,
    # Ten, not seven: a weekly scan that slips a day or reboots mid-window is
    # not a dead one, and a check that cries wolf on the normal case is a
    # check that gets muted.
    [int]$MaxScanAgeDays = 10,
    # See the guard below. Never the default, and never quiet.
    [switch]$AllowPipelineFromAnyBranch,
    [switch]$Pause
)

$ErrorActionPreference = "Stop"

# -- B-59329: this script had no source guard at all -------------------------
#
# B-59073 established that a pipeline's source is the `main` COMMIT and only
# that, and hardened set-thehub-pipeline.ps1. This script and set-pipeline.ps1
# were left as they were: no branch refusal, no clean-tree check, applying
# whatever was on disk from any branch, dirty. The reasoning and the two
# incidents behind it are in PipelineSource.ps1, next to the code.
#
# THIS IS THE SECURITY PIPELINE, and the exposure is not academic. The fourth
# firing of the defect was a worktree 162 commits behind on a branch that does
# not define `dast-staging` - one apply away from deleting a security lane
# from the server, with nothing on either side of the apply to say so. An
# unguarded applier for personal-soc is a way to silently switch off scanning,
# and that is a shorter path than it should be.
. (Join-Path $PSScriptRoot "PipelineSource.ps1")

$PipelineSourceRef = "main"

Update-PipelineSourceRemote -Root $PSScriptRoot -SourceRef $PipelineSourceRef | Out-Null

# Before the fly check and before anything is read from .env, so a refusal
# costs a second. The evaluation that governs what is actually applied runs
# inside Resolve-PipelineConfig, on the line before the blob is read.
$source = Assert-PipelineSourceIsMain -Root $PSScriptRoot -Pipeline $Pipeline `
    -SourceRef $PipelineSourceRef -AllowAnyBranch:$AllowPipelineFromAnyBranch
if (-not $AllowPipelineFromAnyBranch) {
    Write-Host "Pipeline source: $PipelineSourceRef @ $($source.MainSha.Substring(0, 7)), clean and level with origin." -ForegroundColor DarkGray
}

# Where Concourse is, and the CA it is verified against (TheHub #63313).
. (Join-Path $PSScriptRoot "..\OperatorEndpoint.ps1")
$login = Resolve-ConcourseLogin -Concourse $Concourse -CaCert $CaCert
$Concourse = $login.Url
$caArgs = @($login.CaArgs)

$fly = Join-Path $PSScriptRoot "bin\fly.exe"
if (-not (Test-Path $fly)) {
    throw "fly is missing. Fetch it: curl -sSfL -o bin/fly.exe '$Concourse/api/v1/cli?arch=amd64&platform=windows'"
}

function Read-EnvValue {
    param([string]$Path, [string]$Key)
    $line = Select-String -Path $Path -Pattern "^$Key=" -ErrorAction SilentlyContinue
    if (-not $line) { throw "$Key is not set in $Path" }
    return $line.Line.Split('=', 2)[1].Trim()
}

# Absent is allowed, and the pipeline says so at build time rather than here.
# Throwing would mean nobody can apply the pipeline until they have bought a
# HIBP key - which would block the four jobs that do not need one.
function Read-EnvValueOptional {
    param([string]$Path, [string]$Key)
    $line = Select-String -Path $Path -Pattern "^$Key=" -ErrorAction SilentlyContinue
    if (-not $line) { return "" }
    return $line.Line.Split('=', 2)[1].Trim()
}

$stackEnv = Join-Path $PSScriptRoot ".env"
if (-not (Test-Path $stackEnv)) { throw "Missing $stackEnv" }

# The perimeter gate token lives with the backend, not with the stack, because
# it is the backend's front door rather than this house's - same file and same
# key as set-pipeline.ps1 and set-thehub-pipeline.ps1 read.
$backendEnv = Join-Path $PSScriptRoot "..\..\backend\.env"

$user = Read-EnvValue $stackEnv "CONCOURSE_LOCAL_USER"
$password = Read-EnvValue $stackEnv "CONCOURSE_LOCAL_PASSWORD"

Write-Host "Logging in to $Concourse as $user..." -ForegroundColor Cyan
& $fly --target $Target login --concourse-url $Concourse @caArgs `
    --username $user "--password=$password" --team-name main | Out-Null
if ($LASTEXITCODE -ne 0) { throw "fly login failed" }

# Written to a temp file and deleted afterwards, matching the other two
# set-pipeline scripts. Neither value here is secret; the shape is kept the
# same so there is one way to do this rather than two.
# -- PS-9: a credential manager, not ((vars)) in a file (spec 15 section 6) --
#
# Concourse stores pipeline configuration verbatim, so a secret written to the
# vars file below is readable afterwards by anyone who can run
# `fly get-pipeline`. This pipeline holds only the MinIO pair, and they are
# team-scoped in Vault because all three pipelines use the same credential -
# three copies of one secret is three things to rotate.
$vaultToken = Read-EnvValue $stackEnv "CONCOURSE_VAULT_TOKEN" -Optional

function Test-VaultSecret {
    param([string]$Name, [string]$SecretScope = "pipeline")
    if (-not $vaultToken) { return $false }
    # Concourse's own lookup order: pipeline scope, then team scope.
    $paths = if ($SecretScope -eq "team") {
        @("concourse/main/$Name")
    } else {
        @("concourse/main/$Pipeline/$Name", "concourse/main/$Name")
    }
    # `-e VAULT_TOKEN` with no value forwards it from this process's
    # environment, so the token is never in docker's command line.
    $prior = $env:VAULT_TOKEN
    $env:VAULT_TOKEN = $vaultToken
    try {
        foreach ($p in $paths) {
            # Only presence is read; the value never leaves the container.
            docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN `
                mykronos-vault vault read -format=json $p 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { return $true }
        }
    } finally { $env:VAULT_TOKEN = $prior }
    return $false
}

$fromVault = @()
$fromFile = @()
$secretVars = @()

function Add-Secret {
    param([string]$Name, [scriptblock]$Fallback, [string]$SecretScope = "pipeline")
    if (Test-VaultSecret -Name $Name -SecretScope $SecretScope) {
        $script:fromVault += $Name
        return
    }
    $script:fromFile += $Name
    $script:secretVars += ("{0}: '{1}'" -f $Name, (& $Fallback))
}

Add-Secret -Name "minio-access-key" -SecretScope team -Fallback { Read-EnvValue $stackEnv 'MINIO_ROOT_USER' }
Add-Secret -Name "minio-secret-key" -SecretScope team -Fallback { Read-EnvValue $stackEnv 'MINIO_ROOT_PASSWORD' }
# Team scope: every pipeline that talks to Mykronos presents the same gate
# token, and three copies of one secret is three things to rotate. Added for
# the oracle job - it is the only lane here that calls a gated endpoint rather
# than the ingestion API, which authenticates with the repo token alone.
Add-Secret -Name "mykronos-gate-token" -SecretScope team -Fallback { Read-EnvValue $backendEnv 'MYKRONOS_GATE_TOKEN' }

# PS-9. These two were written straight into $varsFile as literals, which put
# them in the applied config for anyone who can run `fly get-pipeline` -- the
# exact thing the comment beside the vars array says Vault resolution exists to
# prevent, applied to the Slack tokens and not to these. The drift check
# reported it as `CREDENTIALS INLINE: ((personal-soc-ingestion-token))` and
# nobody saw it, because nothing runs the drift check (#368).
#
# Through Add-Secret they are referenced when Vault holds them and, when it does
# not, still written to the file -- but announced in yellow rather than
# silently. Losing the loud fallback would trade one silent exposure for
# another.
# Three capabilities report against this token - secrets, iac and oracle.
# Empty is allowed for the two scanning lanes: the scan still runs and still
# gates, and says loudly in the build log that nothing was filed. The oracle
# job is the exception and fails instead, because a risk decision that was
# never requested is an unevaluated commit rather than a clean one. Mint one
# with `mykronos rotate-token ToddGBenson/personal-soc`.
Add-Secret -Name "personal-soc-ingestion-token" -Fallback { Read-EnvValueOptional $stackEnv 'PERSONAL_SOC_INGESTION_TOKEN' }
# Optional. Without it skill-integrity inventories the model IDs it finds and
# states plainly that it validated none of them.
Add-Secret -Name "anthropic-api-key" -Fallback { Read-EnvValueOptional $stackEnv 'ANTHROPIC_API_KEY' }

if ($fromVault) {
    Write-Host "Resolving from Vault: $($fromVault -join ', ')" -ForegroundColor DarkGray
}
if ($fromFile) {
    Write-Host "NOT in Vault, so written into the pipeline config where" -ForegroundColor Yellow
    Write-Host "``fly get-pipeline`` can read them back: $($fromFile -join ', ')" -ForegroundColor Yellow
}

# Two values that are not secrets and still come only from Vault (TheHub
# #63537): this repository is public, and where `registry` and `minio-endpoint`
# point is not for it. So there is no fallback here to write into the vars
# file, and a missing one is said, not refused: the config applied below is the
# same either way, and resolves as soon as the value is in Vault.
$notInVault = @(@("registry", "minio-endpoint") | Where-Object { -not (Test-VaultSecret -Name $_) })
if ($notInVault) {
    Write-Host "NOT readable in Vault, and nothing else supplies them: $($notInVault -join ', ')" -ForegroundColor Red
    Write-Host "  Every step and resource check that names one will error until they are." -ForegroundColor Red
    Write-Host "  Set one:   .\vault-secret.ps1 set <name> -Scope team" -ForegroundColor DarkGray
    Write-Host "  Sealed?    .\vault-unseal.ps1" -ForegroundColor DarkGray
}

$varsFile = Join-Path ([System.IO.Path]::GetTempPath()) "personal-soc-vars-$(Get-Random).yml"
$tempConfig = $null
try {
    @(
        "scan-timezone: $TimeZone",
        "netassess-bucket: $NetassessBucket",
        "netassess-max-age-days: $MaxScanAgeDays",
        "monitor-bucket: $MonitorBucket",
        "skills-release-bucket: $SkillsBucket",
        "skills-install-timeout-minutes: $SkillsInstallTimeoutMinutes",
        # Both may be empty; breach-check is the only job that reads them and
        # it fails with an explanation rather than a stack trace when they are.
        # Quoted because an address list is a plain scalar full of punctuation
        # and an empty value must parse as a string, not as YAML null.
        "hibp-api-key: '$(Read-EnvValueOptional $stackEnv 'HIBP_API_KEY')'",
        "monitor-emails: '$(Read-EnvValueOptional $stackEnv 'MONITOR_EMAILS')'",

        # Reporting. Host IP, not a Docker name: garden task containers resolve
        # through the public servers set in compose and have never heard of
        # `mykronos`. The same address as set-pipeline.ps1.
        "mykronos-url: http://192.168.65.254:8100",
        # v4, cut for the pipeline standard (D-078), and the first bump made
        # *before* anything broke: pin-check named `mykronos.junit_stage` as
        # missing the moment the lanes started calling it. The two before it
        # were found by a human noticing a lane behaving oddly days later
        # (D-051 at 53 commits, D-074 at 61), which is what that check exists
        # to replace.
        #
        # Still a chosen commit rather than a floating tag: pinning is what
        # makes a scan reproducible, and the cost of pinning is remembering to
        # move it. v3 is untouched and stays where it is.
        #
        # `pin-check` in the mykronos pipeline is what remembers now — it
        # installs this exact ref and fails if the runner modules and CLI
        # flags the pipelines pass are not in it. When it fails, cut the next tag here.
        #
        # v7. Held at v5 earlier on 2026-08-25 because v6 sent `cwe_ids`
        # (spec 28 §1) to a backend that forbade extra keys and 422'd the
        # whole batch; the backend now accepts it and v7 omits it when empty.
        # See the longer note in set-pipeline.ps1 for the ordering rule:
        # deploy the backend first, then move the pin.
        "mykronos-ref: v18"

        # slack-bot-token and slack-alert-channel are deliberately NOT here.
        # They resolve through the Vault credential manager at team scope
        # (`concourse/main/<name>`), which is the difference between a pipeline
        # that *references* a secret and one that *contains* it - `fly
        # get-pipeline` prints this config back to anyone on the team, and
        # everything written to $varsFile ends up in it.
    ) + $secretVars | Set-Content -Path $varsFile -Encoding UTF8

    Write-Host "Applying the pipeline..." -ForegroundColor Cyan
    # Output discarded, and this is not tidiness. `fly set-pipeline` prints the
    # *resolved* configuration as a diff, with every `((var))` already
    # substituted - so an ordinary run of this script scrolls the ingestion
    # token, the gate token and any deploy key across the terminal, into the
    # scrollback, and into whatever is recording the session.
    #
    # Spec 15 section 6 and spec 16 section 11 both say no credential appears
    # in pipeline YAML or in build logs. Neither covered set-pipeline's own
    # output, which is the one place they were all visible at once.
    #
    # Errors still surface: fly writes those to stderr, and $LASTEXITCODE is
    # checked below either way. The real fix is a credential manager, so that
    # the config never contains a secret to print (spec 15 section 6) - this
    # closes the hole in the meantime.

    # Second evaluation, from a fresh read of git, and the last thing that
    # happens before the apply. Nothing between this line and `fly` below
    # waits on anything, so there is no window for the tree to move through.
    #
    # The refusals and the `git show` are one call because the path this
    # returns is the only `--config` there is - this script cannot skip the
    # guard and still have something to apply, which is the property that
    # stops the next sibling being left behind.
    $applied = Resolve-PipelineConfig -Root $PSScriptRoot -Pipeline $Pipeline `
        -RelativePath "pipelines\personal-soc.yml" -SourceRef $PipelineSourceRef `
        -AllowAnyBranch:$AllowPipelineFromAnyBranch
    if ($applied.Temp) { $tempConfig = $applied.Path }

    & $fly --target $Target set-pipeline --pipeline $Pipeline `
        --config $applied.Path `
        --load-vars-from $varsFile --non-interactive | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "fly set-pipeline failed" }
} finally {
    if (Test-Path $varsFile) { Remove-Item $varsFile -Force }
    if ($tempConfig -and (Test-Path $tempConfig)) { Remove-Item $tempConfig -Force }
}

if ($Pause) {
    & $fly --target $Target pause-pipeline --pipeline $Pipeline
    Write-Host "`nPipeline applied and left paused." -ForegroundColor Yellow
} else {
    & $fly --target $Target unpause-pipeline --pipeline $Pipeline
    Write-Host "`nPipeline applied and unpaused." -ForegroundColor Green
}

# breach-check is paused when there is no key for it to check with.
#
# Same call set-thehub-pipeline.ps1 makes for cloud-posture without an Azure
# principal, and the same lesson L0001 recorded for the osv lane: a job that is
# red forever for a reason nobody intends to fix this week is a job people
# learn to scroll past, which costs more than the check it was not doing. The
# in-job error message stays -- it is what greets whoever unpauses it early --
# but the resting state is visibly off, not visibly broken.
#
# Put HIBP_API_KEY (and MONITOR_EMAILS) in deploy\concourse\.env and re-run
# this; it unpauses itself.
$hibpKey = Read-EnvValueOptional $stackEnv 'HIBP_API_KEY'
if ($hibpKey) {
    & $fly --target $Target unpause-job --job "$Pipeline/breach-check" | Out-Null
    Write-Host "breach-check is enabled (HIBP key configured)." -ForegroundColor DarkGray
} else {
    & $fly --target $Target pause-job --job "$Pipeline/breach-check" | Out-Null
    Write-Host "breach-check paused: no HIBP API key (~`$4/mo, haveibeenpwned.com/API/Key)." -ForegroundColor Yellow
}

Write-Host "  Weekly triggers in $TimeZone; scans read from '$NetassessBucket', stale after $MaxScanAgeDays days"
Write-Host "  $Concourse/teams/main/pipelines/$Pipeline"
