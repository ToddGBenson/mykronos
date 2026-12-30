<#
.SYNOPSIS
    Log in to the local Concourse and apply the Mykronos pipeline.

.DESCRIPTION
    Reads credentials from .env (this stack) and from ../../backend/.env (the
    Mykronos ingestion and gate tokens), writes a vars file for the duration of
    the call, and deletes it afterwards. No secret is printed, and none is
    written anywhere git can see.

.PARAMETER AllowPipelineFromAnyBranch
    Apply pipelines\mykronos.yml as this working tree holds it - whatever
    branch that is, and including edits that are in no commit - instead of
    reading it out of the `main` commit. For trying a pipeline change before
    it is merged.

    It announces itself in red on every run, naming the branch and the SHA,
    because the failure this guards against is not "somebody applied from a
    branch". It is "somebody applied from a branch and nothing said so".

.NOTES
    ASCII only - see setup.ps1 for why.
#>

[CmdletBinding()]
param(
    [string]$Target = "mykronos",
    [string]$Pipeline = "mykronos",
    # Empty: the shared setting (Get-ConcourseEndpoint in ..\OperatorEndpoint.ps1,
    # TheHub #63313), today's loopback address by default.
    [string]$Concourse = "",
    # The CA fly verifies an https Concourse against (fly login --ca-cert).
    # Empty: the setting's, with the setting's URL.
    [string]$CaCert = "",
    # See the guard below. Never the default, and never quiet.
    [switch]$AllowPipelineFromAnyBranch,
    [switch]$Pause
)

$ErrorActionPreference = "Stop"

# -- B-59329: this script had no source guard at all -------------------------
#
# B-59073 established that a pipeline's source is the `main` COMMIT and only
# that, and hardened set-thehub-pipeline.ps1. This script and
# set-personal-soc-pipeline.ps1 were left as they were: no branch refusal, no
# clean-tree check, applying whatever was on disk from any branch, dirty. The
# reasoning, the two incidents behind it and why reading from the commit is
# the part that matters are in PipelineSource.ps1, next to the code.
#
# One shared implementation rather than a third copy: this story exists
# because a guard applied to one of three siblings left two behind, and three
# scripts kept in step is that same shape waiting to happen again.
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
    param([string]$Path, [string]$Key, [switch]$Optional)
    $line = Select-String -Path $Path -Pattern "^$Key=" -ErrorAction SilentlyContinue
    if (-not $line) {
        # Absent is a valid answer for a setting whose feature is off, and an
        # error for one the pipeline cannot run without. The caller says which.
        if ($Optional) { return "" }
        throw "$Key is not set in $Path"
    }
    return $line.Line.Split('=', 2)[1].Trim()
}

$stackEnv = Join-Path $PSScriptRoot ".env"
$backendEnv = Join-Path $PSScriptRoot "..\..\backend\.env"
foreach ($file in @($stackEnv, $backendEnv)) {
    if (-not (Test-Path $file)) { throw "Missing $file" }
}

# -- PS-9: a credential manager, not ((vars)) in a file (spec 15 section 6) --
#
# Concourse stores pipeline configuration verbatim, so every secret written to
# the vars file below is readable afterwards by anyone who can run
# `fly get-pipeline`. Vault has been wired into this Concourse since
# 2026-08-13 (CONCOURSE_VAULT_URL in docker-compose.yml) and thehub already
# resolves two credentials through it; this pipeline resolved none, so its
# ingestion token, its gate token and the MinIO keys were all in the config.
#
# Each credential is now probed in Vault first. Present means it is left out
# of the vars file entirely and Concourse resolves it at egress; absent means
# it falls back to the file and the script says so by name. That way moving a
# credential is one `vault-secret.ps1 set` and a re-apply, with no edit here
# and no window where the pipeline cannot be applied.
$vaultToken = Read-EnvValue $stackEnv "CONCOURSE_VAULT_TOKEN" -Optional
function Test-VaultSecret {
    param([string]$Name, [string]$Scope = "pipeline")
    if (-not $vaultToken) { return $false }
    # `concourse/<team>/<pipeline>/<name>` then `concourse/<team>/<name>` is
    # Concourse's own lookup order, so probing the same two paths is the only
    # honest way to answer "will the ((var)) resolve".
    $paths = if ($Scope -eq "team") {
        @("concourse/main/$Name")
    } else {
        @("concourse/main/$Pipeline/$Name", "concourse/main/$Name")
    }
    # `-e VAULT_TOKEN` with no value forwards it from this process's
    # environment, so the token is never in docker's command line.
    $prior = $env:VAULT_TOKEN
    $env:VAULT_TOKEN = $vaultToken
    try {
        foreach ($path in $paths) {
            # Only presence is read. The value never leaves the container, never
            # reaches this process, and therefore never reaches the terminal.
            docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN `
                mykronos-vault vault read -format=json $path 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { return $true }
        }
    } finally { $env:VAULT_TOKEN = $prior }
    return $false
}

# name -> how to produce it if Vault does not have it. Every one of these is a
# secret; anything non-secret stays an ordinary line in the vars file below.
$fallbacks = [ordered]@{
    "mykronos-ingestion-token" = { Read-EnvValue $backendEnv "MYKRONOS_CONCOURSE_TOKEN" }
    "mykronos-gate-token"      = { Read-EnvValue $backendEnv "MYKRONOS_GATE_TOKEN" }
    "minio-access-key"         = { Read-EnvValue $stackEnv "MINIO_ROOT_USER" }
    "minio-secret-key"         = { Read-EnvValue $stackEnv "MINIO_ROOT_PASSWORD" }
    # TheHub #61109: the token `time-travel` files its Hub story with. The
    # backend's own Hub token, which already files briefing-signal stories.
    "hub-story-token"          = { Read-EnvValue $backendEnv "MYKRONOS_HUB_API_TOKEN" }
}

$fromVault = @()
$fromFile = @()
$secretVars = @()
foreach ($name in $fallbacks.Keys) {
    if (Test-VaultSecret -Name $name) {
        $fromVault += $name
    } else {
        $fromFile += $name
        $secretVars += "${name}: $(& $fallbacks[$name])"
    }
}

if ($fromVault) {
    Write-Host "Resolving from Vault: $($fromVault -join ', ')" -ForegroundColor DarkGray
}
if ($fromFile) {
    Write-Host "NOT in Vault, so written into the pipeline config where" -ForegroundColor Yellow
    Write-Host "``fly get-pipeline`` can read them back: $($fromFile -join ', ')" -ForegroundColor Yellow
    Write-Host "  Move one:  .\vault-secret.ps1 set <name> -Scope pipeline -Pipeline $Pipeline" -ForegroundColor DarkGray
    Write-Host "  Sealed?    .\vault-unseal.ps1" -ForegroundColor DarkGray
}

# Slack is a bot token plus a channel at team scope, resolved from Vault the
# way thehub and personal-soc already resolve them - so this host has one
# Slack identity and no config contains its credential. The notifier checks
# for empty and skips, so a sealed Vault degrades to "no notification" rather
# than to a second failure on top of the one it was reporting.
if (Test-VaultSecret -Name "slack-bot-token" -Scope "team") {
    Write-Host "Slack alerts resolve from Vault (concourse/main/slack-bot-token)." -ForegroundColor DarkGray
} else {
    Write-Host "Slack credential not readable in Vault: every notifier will skip." -ForegroundColor Yellow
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

$user = Read-EnvValue $stackEnv "CONCOURSE_LOCAL_USER"
$password = Read-EnvValue $stackEnv "CONCOURSE_LOCAL_PASSWORD"

Write-Host "Logging in to $Concourse as $user..." -ForegroundColor Cyan
& $fly --target $Target login --concourse-url $Concourse @caArgs `
    --username $user "--password=$password" --team-name main | Out-Null
if ($LASTEXITCODE -ne 0) { throw "fly login failed" }

# The ingestion token is minted per repository by Mykronos and rotates on a
# 90-day cycle (spec 12 section 2). This reads whichever is current rather
# than keeping a second copy that would silently go stale.
$varsFile = Join-Path ([System.IO.Path]::GetTempPath()) "mykronos-pipeline-vars-$(Get-Random).yml"
$tempConfig = $null
try {
    @(
        # Host IP, not a Docker name: garden task containers resolve through
        # the public servers set in compose and have never heard of
        # `host.docker.internal` or `minio`. An IP needs no resolver.
        #
        # 192.168.65.254, not the host's LAN address (TheHub #60841):
        # it is the address Docker Desktop answers `host.docker.internal`
        # with, and it lands on this machine's loopback. That is what lets
        # 8100, 9000, 5000 and the TheHub ports publish on 127.0.0.1 and
        # leave the LAN entirely. Measured 2026-10-18 from the worker's own
        # network namespace: a service published on 127.0.0.1 answers on
        # 192.168.65.254 and refuses on the LAN address.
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
        # v7, and the history is worth keeping because it names the one
        # ordering rule this pin has.
        #
        # v6 broke ingestion on 2026-08-25. It carries spec 28 §1, so the
        # uploader sends `cwe_ids` on every finding; the backend deployed at
        # the time predated the field and its submission model forbids extra
        # keys (spec 05 §4), so every SAST and secrets upload 422'd and the
        # findings were lost. Held at v5 until the backend caught up.
        #
        # `pin-check` did not catch it and could not: it asserts the pinned
        # package still has the modules and flags the pipelines invoke, which
        # was true. The failure is not the runner missing something — it is
        # the runner having something the *backend* does not, which is a fact
        # about two versions and not about one.
        #
        # **Deploy the backend first, then move this.** The ordering matters
        # in one direction only: an old runner against a new backend is fine,
        # because the new backend still accepts what the old one sends. v7 is
        # safe in both directions anyway — it omits `cwe_ids` when empty — but
        # the rule stands for the next field somebody adds.
        "mykronos-ref: v18",
        # The branch the pipeline scans, which every upload now reports rather
        # than each one naming the default branch as a literal (PS-6). One
        # place to change if this pipeline is ever pointed somewhere else.
        "scanned-branch: main",
        # The timezone the `weekly` timer reads its window in (#60014). This
        # line is the reason `mykronos.yml` can now set a `location` at all:
        # the resource had none because this script supplied no such var, and
        # a `((scan-timezone))` nobody supplies applies as an unresolved
        # reference and never fires. Same value and same name as
        # set-thehub-pipeline.ps1 and set-personal-soc-pipeline.ps1 use.
        "scan-timezone: America/Phoenix",
        # How far forward the nightly `time-travel` job moves the clock
        # (TheHub #61109). Longer than NVD_RETRY_DAYS (30), the window behind
        # #1034's bomb; it reaches only windows shorter than itself.
        "time-travel-offset: +45d",
        # Where `time-travel` files its story; the same value
        # set-thehub-pipeline.ps1 gives thehub's `thehub-url`.
        "thehub-url: http://192.168.65.254:8000",
        # The detector benchmark corpus the `bench` job grades (spec 23 §1.6,
        # TheHub #60742). It must be onboarded with synthetic: true.
        "bench-repo: ToddGBenson/mykronos-bench",
        # The demo environment, rebuilt on the host by
        # deploy/demo/Invoke-DemoRebuild.ps1 because dockerd will not start
        # inside a task on this worker. Reached by host IP because a garden
        # task container cannot resolve a Docker service name.
        "demo-host: 192.168.65.254"
        # slack-webhook-url used to be written here. It is not any more: the
        # notifier posts through chat.postMessage with a bot token in an
        # Authorization header, which Vault can substitute, where a webhook's
        # secret sits in the URL path and cannot be (PS-9). Both values resolve
        # at team scope, shared with thehub and personal-soc.
        #
        # Concourse alerts on jobs that failed before they could report; the
        # alerting that matters -- Oracle refusing a commit, a scan recorded as
        # failed, a batch of criticals -- comes from Mykronos itself, which is
        # the only place that can see it whichever CI produced it (spec 16 §14).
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
        -RelativePath "pipelines\mykronos.yml" -SourceRef $PipelineSourceRef `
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

# demo-and-dast is paused until the scan has a resource budget it can live
# within (D-053). Enforced here rather than by a fly pause an operator has to
# remember: a re-apply on 2026-08-15 quietly rescheduled a queued DAST build
# in TheHub's pipeline the same way. Remove this block when D-053 is closed.
& $fly --target $Target pause-job --job "$Pipeline/demo-and-dast" | Out-Null
Write-Host "demo-and-dast paused: D-053, no resource budget for the scan yet." -ForegroundColor Yellow

Write-Host "  $Concourse/teams/main/pipelines/$Pipeline"
