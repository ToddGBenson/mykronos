<#
.SYNOPSIS
    Pull the images the pipeline published and bring the Mykronos stack up.

.DESCRIPTION
    The host half of the deploy (spec 15 §3, D-038). CI builds images and
    pushes them to a registry; this pulls and restarts. Nothing in the
    pipeline can run this, deliberately: a CI task with the host's Docker
    socket could restart anything on this machine, which is the risk spec 15
    §7 raises about a worker sitting inside the LAN. A registry is a one-way
    handoff, and that property is what survived the move to Actions unchanged.

    BY DIGEST, NEVER BY TAG (TheHub #62970). Every path pulls
    `<registry>/<image>@sha256:...`, never `<registry>/<image>:<sha>`. The
    LAN registry (localhost:5000, the default) takes anonymous pushes, so a
    tag names whatever was pushed under it last: anyone who can reach the
    registry could have chosen what a by-tag deploy shipped. -Fast pulls the
    digests promote's verdict names (below); a deploy without -Fast, and
    -Restore, pull the digests publish-backend and publish-frontend's kaniko
    steps printed for the commit, read from Concourse (DeployVerdict.ps1,
    Get-PublishedDigest). No record, a publish build still running, or a
    Concourse that cannot be read refuses before anything moves
    (`digest_unverified`); -Force does not pass it. The digests are in the
    ledger's `deploying` (or `restore`) line. A tag moved after publish
    changes nothing that deploys. GHCR (spec 32 section 4.1, the old default) is
    not a source any more: its images are separate builds whose digests no
    record names.

    THERE IS NO `:latest` ANY MORE (D-125). `delivery.yml` publishes `:${SHA}`
    on every push and that is the whole tagging model. The `promote` workflow
    that used to move `:latest` behind a production approval has been retired:
    it never once ran in its entire history - 99 runs, 99 cancelled, zero
    completions - and left `:latest` pointing at an image OLDER than the last
    production deploy. A default that ships something older than what is
    already running is worse than having no default.

    So the sha is mandatory. That is not a new burden: every real deploy for
    months already passed `-Tag <sha>`, because `:latest` could not be
    trusted. D-125 makes the practice the contract.

    WHERE THE HUMAN GATE WENT. It did not disappear - it was never anywhere
    else. Running this script is the deploy decision, and it has always been a
    manual action on this host. The promote approval was a second gate layered
    on top, and it was the one that never worked.

    THE MACHINE SAYS NO AGAIN (#60487, D-126). Retiring the tag left nothing
    mechanical between a `no_go` and production - the exact hole D-047 existed
    to close. This script now asks the platform what the risk gate decided
    about the sha before it pulls anything, and REFUSES a commit the gate
    refused unless -Force is passed with a reason that is recorded.

    THE RATCHET, AND IT FAILS CLOSED (D-183, operator decision 2026-11-15).
    Since D-183 the question is not "what did the gate decide about this sha"
    but "may this sha replace the one running", asked of
    POST /api/oracle/deploy-gate with the running image's MYKRONOS_BUILD_SHA as
    the baseline; the POST also records the answer in the platform's creep
    ledger, and the GET on that path is the read-only question (TheHub
    #62760). The platform refuses a deploy that raises the risk score beyond
    a 0.5 tolerance or brings an open critical or high the running commit
    lacks; once the repository has been below No-Go a deploy must be no worse
    than what runs (D-185, operator decision 2026-12-03); and it allows a fix
    that lowers the score while still No-Go. Both
    scores are measured over one findings snapshot, so a CVE published since
    the running commit was scanned moves both equally and refuses nothing.

    It supersedes D-126's fail-open posture and D-159's "only the floor
    refuses". Everything that is not an explicit `allow` stops before
    anything is pulled: a refusal, a sha nothing has scored, and a platform
    this host could not ask (unreachable, no token, an answer that is not a
    ratchet verdict). The cost D-126 named is real - a sealed Vault or a
    down backend now blocks the deploy that would fix it - and the answer to
    it is -Force with a recorded reason, which is the operator's alone.
    Agents never pass -Force.

    THE OUTCOMES DO NOT LOOK ALIKE. An allow is ONE quiet line; every refusal
    names its codes and scores, and every run's verdict is repeated as the
    last line on the screen and appended to `deploy-risk-log.jsonl` beside
    this script, refusals and overrides included.

    AND IT WAITS FOR THE ANSWER (#735). The gate is not part of Delivery: it
    runs in Concourse after every scan lane for the commit has finished,
    which on 2026-09-29 was 29 and 32 minutes after Delivery went green. So
    when the ratchet answers only `no_decision` this script polls, for
    -GateWaitMinutes (45 by default), and then refuses as NOT JUDGED, naming
    the nearest ancestor the gate did score.

    THE FAST PATH (-Fast, TheHub #62424, FD-4 of epic 61328). The wait above
    is for a verdict Concourse already computes after staging. With -Fast this
    script reads it instead of waiting: promote's `deploy-verdict` step, which
    runs only after oracle-gate passed, prints one DEPLOY VERDICT block naming
    the backend and frontend digests, and DeployVerdict.ps1 accepts it only
    when each digest is the one publish-backend or publish-frontend's kaniko
    step printed for the commit. A missing verdict, one for another digest, or
    a Concourse that cannot be read refuses before anything moves
    (`digest_unverified`). The ratchet is still asked, once, without waiting
    (D-183 unchanged). Then: the images are pulled BY DIGEST and their stamps
    checked; the running images' ids are kept as the way back; compose up;
    health; the stamp; a smoke of /healthz; and a 15-minute watch
    (DeployWatch.ps1). A failure or breach anywhere after the swap switches
    back to the previous images and exits non-zero, with an `event=switch_back`
    line in the ledger. The Hub recorder and the release notes (TheHub
    #61703) run only after the watch held. Without -Fast the stage above
    (verdict, the digests pulled, the switch-back) does not run; that path
    pulls by the digest the publish job recorded for the commit, read from
    Concourse under the lock, and refuses as `digest_unverified` when it
    cannot (TheHub #62970). It is no longer a way back from a Concourse
    that cannot be read: with Concourse unreadable neither path deploys,
    and no scripted way back exists yet (TheHub #63292 tracks an explicit
    -Digest escape hatch).

    THE STACK HOST (TheHub #63477, G9e). When the operator's private
    config sets MykronosDeployTarget = 'stack-deploy' (StackDeployClient.ps1),
    production runs on the stack host and only -Fast deploys there; every
    path that would run this host's Docker refuses (`usage`). The verdict,
    the ratchet (asked at https://mykronos.toddbenson.net), the downgrade
    check and the ledger stay here. The running commits and the way back come
    from the host's deploy tool (`status`), over an ssh alias. After the
    lock the tool checks both services (a refusal is `stack_refused`,
    `stack_busy` or `stack_unreachable`, before anything moved), deploys the
    backend, then the frontend, by the verdict's digests, and watches each;
    the public /healthz must answer after each. A frontend that fails puts
    the backend back on the pair it ran before: `switched_back`, or
    `switch_back_failed` when that does not complete or when nobody can say
    which frontend runs; `superseded` when someone else replaced a digest
    during its watch. DEPLOY-RESULT then also carries
    "target":"stack-deploy" and every call's outcome ("steps").

    Nothing on this host is read for it: no docker, no Vault, no registry
    and no backend/.env, which moved with the backend. The few values a run
    needs come from a file of the caller's own
    (MykronosStackDeployCallerFile; missing or wrong is `caller_file`): the
    viewer token, and the key that signs the `deploying` ledger line. It
    holds no admin token, so the ratchet is asked with the read-only GET and
    a deploy that raises the score at all is refused (`rise_unrecorded`;
    D-185, operator decision 2026-12-31), and the release notes are not
    written from here.

    SCOPE. D-125 retired the GHCR `:latest`. A SECOND promote exists in the
    Concourse `mykronos.yml` pipeline and still retags `:latest` on the LAN
    registry (the hub host, port 5000); nothing here pulls a tag from it.
    `-Tag` is mandatory either way.

.PARAMETER Tag
    REQUIRED. The commit sha to deploy: the full 40 lowercase hex
    characters (TheHub #62970: the publish record names one commit). Only
    -Restore still takes a prefix of 7 or more, the sha its ledger line
    recorded.

    Rollback after a failed deploy is -Restore with the previous sha: see
    .PARAMETER Restore. Any other deploy of a sha production already
    contains (an ancestor of the running MYKRONOS_BUILD_SHA) is a downgrade,
    and it is refused unless -AllowDowngrade is given: see .PARAMETER
    AllowDowngrade. The deploy reads
    the running container's `MYKRONOS_BUILD_SHA` afterwards and says whether
    the running commit is the one requested, because "healthy" and "running what you asked for" are different
    facts and only the second one is the deploy's job.

.PARAMETER PlatformUrl
    Where to ask the ratchet. The local production backend, and ONLY that:
    http://127.0.0.1:8100 is the one value accepted (D-183). Since the gate
    fails closed, the address it asks is the gate - a listener elsewhere
    that answers {"allow": true} would otherwise ship anything with no
    -Force and no override in the ledger. The parameter stays so the value is
    visible and recorded (`asked` on every ledger line), not so it can move.
    [TheHub #63477] When the operator's MykronosDeployTarget is
    stack-deploy, production runs on the stack host and answers at
    https://mykronos.toddbenson.net, the second and only other value
    accepted; it is then the default, and each target takes only its own.

.PARAMETER GateWaitMinutes
    How long to wait for the risk gate to score the sha when it has not yet
    (#735). Default 45: the gate has answered about 30 minutes after Delivery.
    0 asks once and does not wait - the old behaviour, for an emergency
    deploy where the ledger's NOT JUDGED line is the accepted cost.

.PARAMETER Force
    OPERATOR ONLY; agents never pass it. Deploy a sha the ratchet did not
    allow: refused, never scored, or not asked at all.
    Requires -ForceReason, and the reason
    is written to a ledger beside this script before anything is pulled. An
    override nobody can find afterwards is not an override, it is an
    unrecorded exception.

.PARAMETER Restore
    Redeploy the sha that was running before the most recent deploy, WITHOUT
    asking the ratchet (D-183, operator decision 2026-11-15: "Allow restore
    of the prior sha"). It exists for the rollback after a failed deploy,
    when the backend that answers the ratchet is the thing that failed.

    The sha is not the caller's word. Before every pull, deploy.ps1 writes
    an `event=deploying` line with the running build stamp it replaces
    (`previous`) and an HMAC of it keyed with this host's platform token. A
    restore is accepted only when -Tag is that recorded sha (or a prefix of
    it, the tag a hand deploy may have pulled) for the MOST RECENT
    `deploying` line, and that line verifies. Anything else refuses before
    anything moves (`restore_refused`): a different sha, no ledger, an
    unreadable or edited ledger, a deploy that recorded no running sha, or
    no token to verify with. The restore is recorded as `event=restore`
    before the pull (`restore_unrecorded` if it cannot be). A restore writes
    no `deploying` line, so it can never make the failed sha restorable.

    RESUME (TheHub #63047). When the backend already runs that recorded sha
    (a fast deploy's switch-back put it back, and left a container
    unstarted), -Restore resumes instead of refusing: only if every
    container is on that sha exactly or absent, it starts the ones created
    or exited, recreates an absent one with `compose up --no-deps` from a
    :latest that carries the sha, pulls nothing, and records
    `event=restore, kind=restore_resume` before and `event=resumed` after.
    A container on any other sha, a :latest on another sha, or nothing to
    start refuses (`restore_refused`): a resume never moves forward and
    never touches a third sha.

    A FULL restore pulls by digest, not by tag (TheHub #62970). It reads the
    digests publish-backend and publish-frontend's kaniko steps printed for
    the full sha in the ledger line, from Concourse on loopback, and pulls
    `<registry>/<image>@<digest>`; the digests are recorded in the `restore`
    line. No record, a publish build still running, no source version for
    the sha, or a Concourse that cannot be read refuses as
    `digest_unverified` before anything moves; -Force does not pass it. A
    resume pulls nothing and needs no Concourse.
    Known gap: with Concourse unreadable there is no scripted way back yet
    (TheHub #63292 tracks an explicit -Digest escape hatch).
    Cannot be combined with -Force.

.PARAMETER ForceReason
    Why this refused or unjudged sha ships anyway. Recorded, not just printed.

.PARAMETER AllowDowngrade
    Deploy a -Tag that production already contains (TheHub #62904). Without
    it, a -Tag that is an ancestor of the running MYKRONOS_BUILD_SHA, and not
    that sha itself, refuses before anything moves (`downgrade_refused`): a
    stale offer (main read before a wait, while a newer main shipped) must
    not undo what runs. A rollback stays possible on purpose: after a failed
    deploy, -Restore ships the sha that deploy replaced and is not asked
    this; any other rollback is `-Tag <older sha> -AllowDowngrade`, which
    still goes through the ratchet (-Force is separate). The running sha is
    read with `docker exec mykronos-backend printenv MYKRONOS_BUILD_SHA`, or,
    when that fails (a stopped backend), from the container's config with
    `docker inspect` (TheHub #62920), and placed with git in this checkout
    (one `git fetch origin` when either sha is missing). If the -Tag cannot
    be placed it refuses as `downgrade_unverified`, which -AllowDowngrade
    also passes. With no backend container to read there is nothing to
    downgrade from, and the check is skipped with a line that says so.
    The check runs twice (TheHub #62920): before the risk gate, and again
    once the deploy lock is held, so a deploy that shipped during the gate
    wait cannot turn this one into a silent downgrade, -Force or not. A
    refusal, and every -AllowDowngrade, is recorded in the ledger with
    `when` (before_gate or after_lock); an -AllowDowngrade that cannot be
    recorded refuses (`downgrade_unrecorded`).

.PARAMETER Fast
    Deploy the digests promote's stored verdict names, without waiting for
    the gate, then watch 15 minutes and switch back on a breach (TheHub
    #62424; see THE FAST PATH above). Opt-in. Needs the full 40-character
    -Tag, and pulls from the LAN registry the pipeline pushes to
    (localhost:5000, the default for every path since TheHub #62970); refuses with
    -Restore, and refuses when the running
    containers' images cannot be read (`no_way_back`), so a first deploy on
    an empty host takes the path without -Fast. Watch-AutoDeploy.ps1 passes
    it on its forward deploy.

.PARAMETER AdminToken
    A person's run on the stack-deploy target (TheHub #63619); start it with
    Deploy-ByHand.ps1. A SecureString, so it cannot come from a command line.
    With it the ratchet is asked the recorded question (POST), the run stops
    for a y/n, and the release notes are written. -Force on that target takes
    no token from a caller: this script asks for it, hidden, each time, and it
    passes `score_raised` alone: never an unread answer, an unscored commit,
    an introduced critical or high, or two services on different commits.

    A pipe or a file cannot answer the prompts. THE LIMIT: a prompt cannot
    tell a person from a program that already runs as that person and types
    into their console. The admin token is what such a program does not have;
    type it nowhere else and keep it out of every file.

.PARAMETER PerimeterToken
    The perimeter gate's token, for the release notes and the platform's copy
    of an override. Only with -AdminToken; without it those two are skipped.

.PARAMETER MigrateFrom
    Copy an existing lake and operational database into the volume before
    starting. Do this once, on the first cutover from host processes: without
    it the containers start on an empty volume and every finding, decision
    and archived scan stays behind on the host.

.NOTES
    ASCII only - see deploy/concourse/setup.ps1.
#>

[CmdletBinding()]
param(
    # [TheHub #62970] The LAN registry the pipeline pushes to, and the only
    # one whose digests a publish record names. Every pull is by digest, so a
    # registry here decides availability, never content.
    # [TheHub #63474] Empty is the operator's ONE registry setting
    # (Get-RegistryEndpoint in deploy\OperatorEndpoint.ps1, key Registry),
    # today's localhost:5000 when the file names none. Pass it for one run.
    [string]$Registry = "",
    # Which published image to deploy. REQUIRED, and a commit sha (D-125).
    #
    # There is no default and `latest` is no longer a thing to pass. `:latest`
    # was retired because the gate that owned it never once ran: 99 promote
    # runs, 99 cancelled, zero completions, and the tag left pointing at an
    # image OLDER than the last production deploy. A default that ships
    # something older than what is already running is worse than no default.
    #
    # Naming the sha is now the deploy decision. It was always the real one --
    # every deploy for months passed `-Tag <sha>` because `:latest` could not
    # be trusted -- and D-125 makes the practice the contract.
    #
    # Rollback after a failed deploy is -Restore with the previous sha: it
    # ships that sha without asking the ratchet (D-183), and only that sha.
    # Any other older sha needs -AllowDowngrade (TheHub #62904).
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-f]{7,40}$')]
    [string]$Tag,
    # Where to ask what the risk gate decided about $Tag (#60487). The same
    # backend this script already deploys and checks, so the new dependency
    # is a route, not a machine. Pinned (D-183): see .PARAMETER PlatformUrl.
    # A throw rather than ValidateScript's ErrorMessage, which Windows
    # PowerShell 5.1 does not parse.
    [ValidateScript({
        if ($_ -ceq 'http://127.0.0.1:8100' -or $_ -ceq 'https://mykronos.toddbenson.net') { $true }
        else { throw "-PlatformUrl must be http://127.0.0.1:8100, the production backend this script deploys (D-183), or https://mykronos.toddbenson.net for the stack-deploy target (TheHub #63477). The ratchet's answer is the gate; it is not asked anywhere else." }
    })]
    [string]$PlatformUrl = "http://127.0.0.1:8100",
    # How long to wait for the gate to answer about $Tag (#735). 0 = ask once.
    [ValidateRange(0, 180)]
    [int]$GateWaitMinutes = 45,
    # Ship a sha the gate refused or never scored. Needs -ForceReason; see the banner it
    # prints and the ledger it writes.
    [switch]$Force,
    [string]$ForceReason,
    # Redeploy the sha the most recent deploy replaced, without asking the
    # ratchet; only that sha, read from the ledger. See .PARAMETER Restore.
    [switch]$Restore,
    [string]$MigrateFrom,
    [switch]$NoStart,
    # Deploy the digests the stored verdict names, no wait, a 15-minute watch
    # and a switch-back (TheHub #62424). See .PARAMETER Fast.
    [switch]$Fast,
    # Deploy a sha production already contains (TheHub #62904). See
    # .PARAMETER AllowDowngrade.
    [switch]$AllowDowngrade,
    # A person's run on the stack-deploy target (TheHub #63619).
    [securestring]$AdminToken,
    [securestring]$PerimeterToken
)

$ErrorActionPreference = "Stop"
# [TheHub #62424] From here to compose up is what -Fast's DEPLOY-TIMING line reports.
$calledAt = Get-Date
$here = $PSScriptRoot
# The repository the ratchet judges $Tag in (D-183). Not a parameter: this
# script deploys MyKronos and nothing else, and for this platform's own
# repository the backend compares the running sha this script sends with its
# own build stamp and refuses a disagreement.
$Repo = "ToddGBenson/mykronos"

# [TheHub #61644] A PRE-MOVE REFUSAL IS NOT AN ATTEMPT. Every stop before the
# first change to the host (the risk gate refused or never scored the sha, the
# lock is held, a pull failed, an override could not be recorded, the env file
# is missing) ends here: ONE machine-readable line,
#   DEPLOY-PRE-MOVE-REFUSAL kind=<kind>
# then the same throw as before (a non-zero exit; 75 for the lock, as
# before). Watch-AutoDeploy.ps1 reads the line with the non-zero exit and
# records the sha as NOT attempted, so it retries once the blocker clears;
# anything that fails after this point prints no such line, is an attempt
# and is not retried. Keep the kinds in step with Get-PreMoveRefusal
# (AutoDeploy.ps1).
#
# [TheHub #63054, N5] HOW A -Fast RUN ENDED, IN ONE LINE. Every exit of
# deploy.ps1 -Fast prints exactly one
#   DEPLOY-RESULT {"outcome":..,"tag":..,"kind":..,"running_sha":..,"frontend_sha":..,"switch_back_ok":..}
# outcome: refused (a pre-move refusal; kind is its kind), staged (-NoStart),
# held, switched_back and switch_back_failed (kind is the breach), superseded,
# and error (a throw nothing above named; the trap below). running_sha and
# frontend_sha are the containers' own stamps when it printed. Watch-AutoDeploy
# reads it before it looks at health: a failed switch-back can leave the new
# sha healthy. Without -Fast nothing is printed.
$script:deployResultWritten = $false
function Write-DeployResult {
    param([Parameter(Mandatory = $true)][string]$Outcome, [string]$Kind, [AllowNull()][object]$SwitchBackOk = $null)
    if (-not $Fast -or $script:deployResultWritten) { return }
    $script:deployResultWritten = $true
    # Read here, not with Get-RunningBuildSha: the first refusals come before
    # that function is defined. Never throws.
    $stamps = @{ "mykronos-backend" = $null; "mykronos-frontend" = $null }
    # [TheHub #63477] On the stack host the stamps are `status`'s, and the
    # line names the target and every call the tool answered. With no target
    # read (target_invalid) nobody knows where to look, so they stay null:
    # this host's containers may not be production's.
    $remote = ($stackTarget -and $stackTarget.Remote)
    foreach ($name in @("mykronos-backend", "mykronos-frontend")) {
        if (-not $stackTarget) { continue }
        if ($remote) {
            try { $stamps[$name] = Get-StackDeployRunningSha -Target $stackTarget -Service $name -Quiet } catch { $stamps[$name] = $null }
            continue
        }
        try {
            $envLines = docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $name 2>$null
            if ($LASTEXITCODE -eq 0) {
                foreach ($l in @($envLines)) { if ("$l" -match '^MYKRONOS_BUILD_SHA=(.*)$') { $stamps[$name] = $Matches[1].Trim() } }
            }
        } catch {
            $stamps[$name] = $null
        }
    }
    $result = [ordered]@{ outcome = $Outcome; tag = $Tag; kind = $(if ($Kind) { $Kind } else { $null })
        running_sha = $stamps["mykronos-backend"]; frontend_sha = $stamps["mykronos-frontend"]; switch_back_ok = $SwitchBackOk }
    if ($remote) {
        $result["target"] = "stack-deploy"
        $result["steps"] = @($stackSteps)
        if ($switchBack) { $result["before"] = $switchBack.Before }
    }
    Write-Host ("DEPLOY-RESULT " + ($result | ConvertTo-Json -Compress -Depth 6))
}
# Any throw that reaches the script without a line of its own (a failing
# re-tag, an unexpected error): `error`, then the same throw as before.
trap { Write-DeployResult -Outcome "error"; break }

function Stop-BeforeMove {
    param(
        [Parameter(Mandatory = $true)][string]$Kind,
        [string]$Message,
        # Set only for the lock: an exit with this code instead of a throw.
        [int]$ExitCode = 0
    )
    Write-DeployResult -Outcome "refused" -Kind $Kind
    Write-Host "DEPLOY-PRE-MOVE-REFUSAL kind=$Kind (nothing was pulled or changed)"
    if ($ExitCode -ne 0) { exit $ExitCode }
    throw $Message
}

# [TheHub #63477] WHERE THIS DEPLOY GOES: MykronosDeployTarget in the
# operator's private config (StackDeployClient.ps1). `local`, the default, is
# this host's Docker, as before. `stack-deploy` is the stack host: only -Fast
# goes there, and nothing below pulls, tags or starts anything on this host.
# Unreadable or unknown refuses: the target decides where production runs.
$stackTarget = $null
$stackSteps = @()
try {
    . (Join-Path $here "StackDeployClient.ps1")
    $stackTarget = Get-MykronosDeployTarget
} catch {
    Stop-BeforeMove -Kind "target_invalid" -Message "The deploy target could not be read: $($_.Exception.Message)"
}
if ($stackTarget.Remote) {
    if (-not $Fast -or $Restore -or $NoStart -or $MigrateFrom) {
        Stop-BeforeMove -Kind "usage" -Message ("MykronosDeployTarget is stack-deploy ($($stackTarget.Source)): MyKronos production " +
            "runs on the stack host, and only -Fast deploys there. -Restore, -NoStart, -MigrateFrom and a deploy without -Fast " +
            "would run this host's Docker, so they are refused. A rollback is a -Fast deploy of the previous sha.")
    }
    if (-not $PSBoundParameters.ContainsKey("PlatformUrl")) { $PlatformUrl = $stackTarget.PlatformUrl }
}
# [TheHub #63619] BY HAND: the caller passed a person's admin token. The
# unattended caller has none to pass, so it can neither record nor force.
$byHand = ($null -ne $AdminToken -and $AdminToken.Length -gt 0)
if ($byHand -and -not $stackTarget.Remote) {
    Stop-BeforeMove -Kind "usage" -Message "-AdminToken is for the stack-deploy target only; on this host the token is read from backend/.env."
}
# A forced deploy's token is typed into THIS process (below, before the
# ratchet is asked): one handed over by a parameter, an environment variable
# or a pipe says nothing about who is there.
$needsPerson = "-Force on the stack-deploy target needs a person at a console: run Deploy-ByHand.ps1 -Action Deploy -Force there. " +
    "It asks for the admin token, hidden, and for a second y; it takes no token from a caller. " +
    "An unattended run cannot force, and neither can one whose input is redirected."
if ($Force -and $stackTarget.Remote -and ($byHand -or -not (Test-PersonCanAnswer))) {
    Stop-BeforeMove -Kind "usage" -Message $needsPerson
}
if ($PlatformUrl -cne $stackTarget.PlatformUrl) {
    Stop-BeforeMove -Kind "usage" -Message ("-PlatformUrl $PlatformUrl is not the production platform of the $($stackTarget.Kind) " +
        "target ($($stackTarget.PlatformUrl)); the ratchet is asked only where production runs (D-183).")
}

# WHOSE VALUES THIS RUN READS ($callerEnv, by name). Local: backend/.env, the
# running backend's own file, which compose is also given. [TheHub #63477]
# stack-deploy: that file moved with the backend, so the caller has one of its
# own with the least credential each call needs (Get-StackDeployCallerFile).
$backendEnv = Join-Path $here "..\..\backend\.env"
if ($stackTarget.Remote) {
    try {
        $callerEnv = Get-StackDeployCallerFile -Target $stackTarget
    } catch {
        Stop-BeforeMove -Kind "caller_file" -Message "The stack-deploy target's own values: $($_.Exception.Message)"
    }
    $callerEnvName = "the caller's own file"
} else {
    if (-not (Test-Path $backendEnv)) { Stop-BeforeMove -Kind "env_missing" -Message "Missing $backendEnv" }
    $callerEnv = $backendEnv
    $callerEnvName = "backend/.env"
}

# [TheHub #63474] WHICH REGISTRY: -Registry for one run, else the operator's
# setting, else today's localhost:5000. Read once, before the gate is asked or
# anything is pulled, so moving the registry (G9 runbook step 2) is a change
# of value, not of code. An unfit value refuses here, its value unprinted.
try {
    . (Join-Path $here "..\OperatorEndpoint.ps1")
    $registryEndpoint = Get-RegistryEndpoint -Registry $Registry
} catch {
    Stop-BeforeMove -Kind "registry_setting" -Message "The registry setting: $($_.Exception.Message)"
}
$Registry = $registryEndpoint.Registry
if ($stackTarget.Remote) {
    Write-Host "Registry: not used from here. The stack host pulls the verdict's digests from its own registry." -ForegroundColor DarkGray
} else {
    Write-Host "Registry: $Registry (from $($registryEndpoint.Source))"
}

function Read-EnvValue {
    param([string]$Path, [string]$Key)
    $line = Select-String -Path $Path -Pattern "^$Key=" -ErrorAction SilentlyContinue
    if (-not $line) { return $null }
    return $line.Line.Split('=', 2)[1].Trim()
}

function Get-RunningBuildSha {
    # The commit mykronos-backend is running, from the image's own
    # MYKRONOS_BUILD_SHA stamp, or $null. Read twice (TheHub #61046): before
    # the pull, for what this deploy replaces, and after it, to confirm what
    # it delivered. See the confirmation step below for why the stamp and
    # not /healthz.
    param([switch]$Quiet)
    # [TheHub #63477] On the stack host, the stamp `status` reports.
    if ($stackTarget -and $stackTarget.Remote) { return (Get-StackDeployRunningSha -Target $stackTarget -Service "mykronos-backend" -Quiet:$Quiet) }
    try {
        $stamp = docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' mykronos-backend 2>$null
        if ($LASTEXITCODE -ne 0) { throw "docker inspect failed" }
        $found = $null
        foreach ($line in $stamp) {
            if ($line -match '^MYKRONOS_BUILD_SHA=(.*)$') { $found = $Matches[1].Trim() }
        }
        if ($found) { return $found }
    } catch {
        if (-not $Quiet) {
            Write-Host "Could not read MYKRONOS_BUILD_SHA from mykronos-backend to confirm the running commit." -ForegroundColor Yellow
        }
    }
    return $null
}

function Read-RunningShaForDowngrade {
    # [TheHub #62904] The commit mykronos-backend runs, for the downgrade
    # check: the one named variable, never the container's environment.
    # $null when the backend is not running (exec fails) or the value is not
    # a sha.
    try {
        $out = @(docker exec mykronos-backend printenv MYKRONOS_BUILD_SHA 2>$null)
        if ($LASTEXITCODE -ne 0) { return $null }
        $value = "$($out | Select-Object -First 1)".Trim().ToLowerInvariant()
        if ($value -match '^[0-9a-f]{7,40}$') { return $value }
    } catch {
        return $null
    }
    return $null
}

function Get-RunningShaForDowngrade {
    # [TheHub #62920] The running commit for the downgrade check, and where it
    # was read: `docker exec` first; when that fails (a stopped backend),
    # $Inspected, the MYKRONOS_BUILD_SHA `docker inspect` read from the
    # container's config, which a stopped container still has. A stopped
    # backend still names what production deployed, so an older -Tag is still
    # a downgrade. -Fresh reads docker inspect now instead of taking
    # $Inspected (the check under the lock: the earlier read may be stale).
    # Sha $null only when neither read a sha.
    param([string]$Inspected, [switch]$Fresh)
    # [TheHub #63477] On the stack host, `status` is the one read there is.
    if ($stackTarget -and $stackTarget.Remote) {
        $sha = $(if (-not $Fresh -and $Inspected -cmatch '^[0-9a-f]{40}$') { $Inspected } else { Get-RunningBuildSha -Quiet })
        return @{ Sha = $sha; Source = $(if ($sha) { "stack-deploy status" } else { $null }) }
    }
    $exec = Read-RunningShaForDowngrade
    if ($exec) { return @{ Sha = $exec; Source = "docker exec" } }
    if ($Fresh) { $Inspected = Get-RunningBuildSha -Quiet }
    if ($Inspected -match '^[0-9a-fA-F]{7,40}$') {
        return @{ Sha = $Inspected.ToLowerInvariant(); Source = "docker inspect (docker exec could not read it: is mykronos-backend stopped?)" }
    }
    return @{ Sha = $null; Source = $null }
}

function Resolve-CheckoutCommit {
    # [TheHub #62904] The full sha git knows $Sha by in $RepoPath, or $null
    # (not in the checkout, or a prefix that names two commits).
    param([string]$RepoPath, [string]$Sha)
    try {
        $out = @(git -C $RepoPath rev-parse --verify --quiet "$Sha^{commit}" 2>$null)
        if ($LASTEXITCODE -ne 0) { return $null }
        $value = "$($out | Select-Object -First 1)".Trim().ToLowerInvariant()
        if ($value -match '^[0-9a-f]{40}$') { return $value }
    } catch {
        return $null
    }
    return $null
}

function Get-DowngradeCheck {
    <#
        [TheHub #62904] Is $Tag a commit production already contains? Placed
        with git in this checkout; one `git fetch origin` when either sha is
        missing (production may run a main newer than this checkout has seen).
        Returns @{ State; Running; Behind; Reason }, State one of:
          no_running - no running sha was read: nothing to downgrade from
          same       - $Tag is the running commit
          forward    - the running commit is an ancestor of $Tag
          diverged   - neither contains the other
          downgrade  - $Tag is an ancestor of the running commit, and not it
          unknown    - git could not place them, even after the fetch
    #>
    param([string]$Tag, [string]$Running, [string]$RepoPath)
    if (-not $Running) {
        return @{ State = "no_running"; Running = $null; Behind = 0; Reason = "no running MYKRONOS_BUILD_SHA was read" }
    }
    $tagFull = Resolve-CheckoutCommit -RepoPath $RepoPath -Sha $Tag
    $runFull = Resolve-CheckoutCommit -RepoPath $RepoPath -Sha $Running
    if (-not $tagFull -or -not $runFull) {
        try { git -C $RepoPath fetch --quiet origin 2>$null | Out-Null } catch { $null = $_ }
        $tagFull = Resolve-CheckoutCommit -RepoPath $RepoPath -Sha $Tag
        $runFull = Resolve-CheckoutCommit -RepoPath $RepoPath -Sha $Running
    }
    if (-not $tagFull -or -not $runFull) {
        $missing = @($(if (-not $tagFull) { "-Tag $Tag" }), $(if (-not $runFull) { "the running $Running" }) | Where-Object { $_ }) -join " and "
        return @{ State = "unknown"; Running = $Running; Behind = 0
            Reason = "$missing is not a commit in the checkout at $RepoPath, even after git fetch origin" }
    }
    if ($tagFull -eq $runFull) { return @{ State = "same"; Running = $Running; Behind = 0; Reason = $null } }
    try {
        git -C $RepoPath merge-base --is-ancestor $tagFull $runFull 2>$null | Out-Null
        $tagIsOlder = $LASTEXITCODE
        if ($tagIsOlder -eq 0) {
            $behind = 0
            $count = @(git -C $RepoPath rev-list --count "$tagFull..$runFull" 2>$null)
            if ($LASTEXITCODE -eq 0 -and "$($count | Select-Object -First 1)".Trim() -match '^\d+$') { $behind = [int]"$($count | Select-Object -First 1)".Trim() }
            return @{ State = "downgrade"; Running = $Running; Behind = $behind; Reason = $null }
        }
        if ($tagIsOlder -eq 1) {
            git -C $RepoPath merge-base --is-ancestor $runFull $tagFull 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { return @{ State = "forward"; Running = $Running; Behind = 0; Reason = $null } }
            if ($LASTEXITCODE -eq 1) { return @{ State = "diverged"; Running = $Running; Behind = 0; Reason = $null } }
        }
    } catch {
        return @{ State = "unknown"; Running = $Running; Behind = 0; Reason = "git merge-base failed: $($_.Exception.Message)" }
    }
    return @{ State = "unknown"; Running = $Running; Behind = 0; Reason = "git merge-base --is-ancestor exited $LASTEXITCODE" }
}

function Invoke-DeployRecorder {
    # TheHub #61046. Tell the backlog which stories this deploy put live.
    #
    # Nothing a deploy here did reached the Hub's story lifecycle, so a story
    # whose code was running sat at "tested" until someone moved it by hand:
    # 53 stall reports were open on 2026-10-27 and 16 stories had been moved
    # by hand in 30 days. The recorder reads the commits between the previous
    # and the new running commit in this checkout and posts the stories they
    # name.
    #
    # The recorder is NAMED IN backend/.env (on the stack-deploy target, in
    # the caller's own file), not here: it lives outside this
    # repository and carries its own credential, so this script holds neither
    # an address nor a secret for it. A .py path runs under python; anything
    # else is invoked directly. Absent, misnamed or failing, it warns and the
    # deploy stands: the deploy happened whatever the record says.
    param([string]$Sha, [string]$PreviousSha)
    # [TheHub #63619] What a run by hand adds to the Hub's deploy record, for a
    # recorder that reads it. No secret is in it.
    if ($byHand) {
        $env:MYKRONOS_DEPLOY_DETAIL = @{ action = "deploy"; by = $env:USERNAME; previous = $PreviousSha; forced = $forced
            reason = $(if ($forced) { $ForceReason } else { $null }); backend_digest = $fastVerdict.Backend; frontend_digest = $fastVerdict.Frontend
            baseline_score = $answer.baseline_score; candidate_score = $answer.candidate_score } | ConvertTo-Json -Compress
    }
    $recorder = Read-EnvValue $callerEnv "MYKRONOS_DEPLOY_RECORDER"
    if (-not $recorder) {
        Write-Host "No MYKRONOS_DEPLOY_RECORDER in ${callerEnvName}: the stories this deploy shipped stay at their gate until moved by hand." -ForegroundColor DarkGray
        return
    }
    if (-not (Test-Path $recorder)) {
        Write-Host "MYKRONOS_DEPLOY_RECORDER names $recorder, which does not exist; this deploy was not recorded." -ForegroundColor Yellow
        return
    }
    $checkout = (Resolve-Path (Join-Path $here "..\..")).Path
    $recorderArgs = @("--repo", "mykronos", "--sha", $Sha, "--checkout", $checkout)
    if ($PreviousSha) { $recorderArgs += @("--since", $PreviousSha) }
    try {
        if ($recorder -like "*.py") {
            & python $recorder @recorderArgs
        } else {
            & $recorder @recorderArgs
        }
        if ($LASTEXITCODE -ne 0) {
            Write-Host "The deploy recorder exited $LASTEXITCODE. The deploy is fine; its stories were not recorded." -ForegroundColor Yellow
        }
    } catch {
        Write-Host "The deploy recorder could not run: $($_.Exception.Message). The deploy is fine; its stories were not recorded." -ForegroundColor Yellow
    } finally {
        $env:MYKRONOS_DEPLOY_DETAIL = $null
    }
}

function Invoke-ReleaseNote {
    # TheHub #61703. Ask the backend, now confirmed running $Sha, to write
    # this release's HTML notes (PREVIOUS..SHA, by pull request) and show
    # them in the dashboard. Called only on a confirmed deploy that is not a
    # -Restore; the backend also refuses a rollback and a sha it is not
    # running. Never fatal: the deploy happened whatever the notes say.
    param([string]$Sha, [string]$PreviousSha, $Answer)
    if ($stackTarget.Remote -and -not $byHand) {
        # [TheHub #63477] POST /api/releases takes the admin token only, and
        # this target holds none. Said, not tried with a token it refuses.
        Write-Host ("Release notes: not written from here. They need the admin token, which the stack-deploy target does not hold; " +
            "write them with it: POST $PlatformUrl/api/releases, sha $Sha, previous_sha $PreviousSha.") -ForegroundColor Yellow
        return
    }
    if ($Sha -notmatch '^[0-9a-f]{40}$' -or $PreviousSha -notmatch '^[0-9a-f]{40}$') {
        Write-Host "No release notes: the previous or new build stamp is not a full sha." -ForegroundColor DarkGray
        return
    }
    $body = @{ sha = $Sha; previous_sha = $PreviousSha }
    if ($Answer) {
        $body.gate = @{ verdict = "$($Answer.verdict)"; direction = "$($Answer.direction)";
            baseline_score = $Answer.baseline_score; candidate_score = $Answer.candidate_score;
            introduced = $Answer.introduced; fixed = $Answer.fixed }
    }
    $noteHeaders = @{ Authorization = "Bearer $riskToken" }
    if ($byHand -and $gateToken) { $noteHeaders["X-Hub-Token"] = $gateToken }
    try {
        $made = Invoke-RestMethod -Method Post -Uri "$PlatformUrl/api/releases" `
            -Headers $noteHeaders -ContentType "application/json" `
            -Body ($body | ConvertTo-Json -Depth 4 -Compress) -TimeoutSec 120
        Write-Host "Release notes: $($made.pull_requests.Count) pull requests, in the dashboard." -ForegroundColor DarkGray
    } catch {
        Write-Host "Release notes were not written: $($_.Exception.Message). The deploy is fine." -ForegroundColor Yellow
    }
}

function Complete-ConfirmedDeploy {
    # [TheHub #62424] What a fast deploy does once its 15-minute watch held:
    # the Hub recorder, then the release notes (TheHub #61703), in the order
    # the confirmed branch without -Fast runs them. Never before the watch: a
    # deploy that is switched back shipped nothing. Never on a restore either:
    # -Fast refuses -Restore before anything moves.
    param([string]$Sha, [string]$PreviousSha)
    Invoke-DeployRecorder -Sha $Sha -PreviousSha $PreviousSha
    Invoke-ReleaseNote -Sha $Sha -PreviousSha $PreviousSha -Answer $answer
}

function Confirm-ByHand {
    # [TheHub #63619] A person's y, or nothing moves. Anything else stops here,
    # and so does a session that cannot be asked.
    param([string]$Question)
    $said = $null
    if (-not (Test-PersonCanAnswer)) { Write-Host "Nobody can be asked here: the input is redirected." -ForegroundColor Red }
    else { try { $said = Read-Host "$Question y/n" } catch { Write-Host "Nobody can be asked here: $($_.Exception.Message)" -ForegroundColor Red } }
    if ($said -cne "y") {
        Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "declined"; kind = "declined"; deployed = $runningAtGate } | Out-Null
        Stop-BeforeMove -Kind "declined" -Message "Not deployed: the answer was not y. Nothing has been pulled."
    }
}

function Get-ForceBlocker {
    # [TheHub #63619] Why a person's -Force may NOT pass this refusal, or
    # $null. An allow-list: one refusal code, a rise in the score, and nothing
    # else wrong. $Pair is Get-StackDeployWayBack's, $null when unread;
    # -AnswerOnly asks about the answer alone.
    param([hashtable]$Verdict, [AllowNull()][object]$Pair, [switch]$AnswerOnly)
    $said = $Verdict.Answer
    if ($Verdict.State -cne "refused") { return "the ratchet gave no verdict ($($Verdict.State)), and -Force does not pass an answer nobody read" }
    $other = @($said.reasons | ForEach-Object { $_.code } | Where-Object { $_ -cne "score_raised" })
    if (-not @($said.reasons).Count) { return "the refusal names no reason" }
    if ($other.Count) { return "the refusal is not only a raised score ($($other -join ', '))" }
    if (@($said.PSObject.Properties.Name) -cnotcontains "introduced_blocking_ids") { return "the answer does not say whether it introduces a critical or high" }
    if (@($said.introduced_blocking_ids | Where-Object { $_ }).Count) { return "it introduces a critical or high" }
    if ($AnswerOnly) { return $null }
    if (-not $Pair) { return "the stack host names no pair to go back to" }
    if ($Pair.BackendSha -cne $Pair.FrontendSha) { return "the two services run different commits ($($Pair.BackendSha), $($Pair.FrontendSha))" }
    if ($Pair.BackendSha -cne "$($said.deployed_sha)") { return "the ratchet judged against $($said.deployed_sha), and $($Pair.BackendSha) runs" }
    return $null
}

function Get-NextStepText {
    # [TheHub #63619] What a person can do about a refusal on the stack-deploy
    # target. -Force is named only where Get-ForceBlocker would let it pass.
    param([hashtable]$Verdict, [AllowNull()][string]$Blocker)
    $codes = @(if ($Verdict.Answer) { $Verdict.Answer.reasons | ForEach-Object { $_.code } })
    $step = $(if ($codes -ccontains "rise_unrecorded") {
            "The operator can ship it, without -Force: .\Deploy-ByHand.ps1 -Action Deploy -Tag $Tag"
        } elseif (-not $Blocker) {
            "Only the score rises, so the operator can ship it (agents never pass -Force): .\Deploy-ByHand.ps1 -Action Deploy -Tag $Tag -Force -Reason ""<why>"""
        } elseif ($Verdict.State -ceq "unasked") {
            "-Force does not help: it never passes an answer nobody read. Run this again once the platform answers."
        } elseif ($codes -ccontains "evaluation_failed") {
            "-Force does not help. The backend log names the cause by the error id above; if the last confirmed commit can no longer be measured, the way out is the reset in D-183 point 15."
        } elseif ($Verdict.State -ceq "unjudged") {
            "-Force does not help: a commit nothing scored is never forced."
        } else {
            "-Force does not help here ($Blocker). Ship a commit that the ratchet allows."
        })
    return @("Next: $step",
        "If what runs now is broken: .\Deploy-ByHand.ps1 -Action Back -Reason ""<why>"" puts the previous pair back and asks the platform nothing. If it refuses,",
        "the stack host's own console has the same deploy tool (TheHub, docs/runbooks/stack-deploy.md).")
}

# ---------------------------------------------------------------------------
# THE RISK GATE (#60487, D-183). Runs before anything is pulled, so a refusal
# costs nothing and leaves the host exactly as it was.
# ---------------------------------------------------------------------------

$riskLedger = Join-Path $here "deploy-risk-log.jsonl"

function Write-RiskBanner {
    <#
        Deliberately loud, and deliberately NOT what a normal run looks like.
        The clean path prints one grey line; only the two cases that mean "no
        gate ran" get this. If banners start appearing on every deploy,
        something is broken - that is the point.
    #>
    param([string]$Heading, [string[]]$Lines, [string]$Color)
    $rule = "=" * 74
    Write-Host ""
    Write-Host $rule -ForegroundColor $Color
    Write-Host "  $Heading" -ForegroundColor $Color
    Write-Host $rule -ForegroundColor $Color
    foreach ($line in $Lines) { Write-Host "  $line" -ForegroundColor $Color }
    Write-Host $rule -ForegroundColor $Color
    Write-Host ""
}

function Write-RiskLedger {
    <#
        The durable half. A printed warning dies with the console buffer, and
        the whole complaint in #60487 is that a warn-and-proceed path leaves
        no trace anybody can go back to. Every run appends one line - not only
        the overrides - because "could not ask" needs a record at least as
        much as "asked and was refused" does.

        Returns $true only if the line is on disk. Callers that are recording
        an override treat $false as fatal: the record is the price of the
        override, so an override that cannot be recorded does not happen.
    #>
    param([hashtable]$Entry)
    try {
        $Entry["at"] = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        $Entry["user"] = $env:USERNAME
        $Entry["host"] = $env:COMPUTERNAME
        # Which platform answered (or was asked), on every line (D-183).
        $Entry["asked"] = $PlatformUrl
        Add-Content -Path $riskLedger -Value ($Entry | ConvertTo-Json -Compress -Depth 8)
        return $true
    } catch {
        Write-Host "Could not write $riskLedger : $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

function Get-DeployingMacText {
    # A random nonce, not the time: ConvertFrom-Json turns an ISO time back
    # into a DateTime, and its string is then not the one that was signed.
    param([string]$DeployTag, [string]$Previous, [string]$Nonce)
    return "deploying|$DeployTag|$Previous|$Nonce"
}

function Get-RestoreTarget {
    <#
        Whether -Tag is the sha the most recent deploy replaced, from the
        ledger alone. Fails closed: any doubt is a refusal with a reason.
        Returns @{ Ok; Resume; Sha; Deploy; Reason }. Resume (TheHub #63047):
        the backend already runs the recorded sha, so the caller may only
        resume what is not running on it.
    #>
    param([string]$Tag, [string]$Key, [string]$Running)
    $no = { param($why) @{ Ok = $false; Sha = $null; Deploy = $null; Reason = $why } }
    if (-not $Key) { return (& $no "there is no platform token in backend/.env to verify the ledger with") }
    if (-not (Test-Path -LiteralPath $riskLedger -PathType Leaf)) {
        return (& $no "there is no deploy ledger ($riskLedger), so no deploy recorded what it replaced")
    }
    try {
        $lines = @(Get-Content -LiteralPath $riskLedger -ErrorAction Stop)
    } catch {
        return (& $no "the deploy ledger could not be read: $($_.Exception.Message)")
    }
    # One pass (TheHub #61730): the ledger only grows, and appending to a
    # PowerShell array copies it, so collecting every entry first and then
    # walking them again was quadratic in the ledger's length. Each nonce's
    # first position is all the replay check below needs.
    $last = $null
    $lastIndex = -1
    $index = -1
    $firstNonce = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
    foreach ($line in $lines) {
        if (-not "$line".Trim()) { continue }
        try {
            $entry = $line | ConvertFrom-Json -ErrorAction Stop
        } catch {
            return (& $no "a deploy ledger line is not JSON, so the ledger was edited or damaged")
        }
        $index++
        if ($entry -and $entry.PSObject.Properties.Name -contains "nonce") {
            $nonce = [string]$entry.nonce
            if (-not $firstNonce.ContainsKey($nonce)) { $firstNonce[$nonce] = $index }
        }
        if ($entry -and $entry.PSObject.Properties.Name -contains "event" -and $entry.event -eq "deploying") {
            $last = $entry
            $lastIndex = $index
        }
    }
    if (-not $last) { return (& $no "the ledger records no deploy, so there is no prior sha to restore") }
    # A replayed copy of a genuine older line carries that line's nonce, which
    # every deploy draws fresh: the latest deploying line's nonce on any
    # earlier line means the line is a replay, whatever the running stamp says.
    $lastNonce = [string]$last.nonce
    if ($lastNonce -and $firstNonce.ContainsKey($lastNonce) -and $firstNonce[$lastNonce] -lt $lastIndex) {
        return (& $no "the most recent deploy line repeats an earlier line's nonce, so it is a replayed copy")
    }
    $previous = [string]$last.previous
    if ($previous -cnotmatch '^[0-9a-f]{40}$') {
        return (& $no "the most recent deploy ($([string]$last.tag)) recorded no running sha")
    }
    $expected = Get-LedgerMac -Key $Key -Text (Get-DeployingMacText -DeployTag ([string]$last.tag) -Previous $previous -Nonce ([string]$last.nonce))
    if ($expected -cne [string]$last.mac) {
        return (& $no "the most recent deploy line does not verify (edited, or written with another token)")
    }
    # Bound to what runs now, so a replayed older line or a truncated ledger
    # cannot re-target the restore: after the failed deploy the unhealthy
    # container still reports the failed deploy's sha. Unreadable is allowed
    # (the backend container may be gone altogether).
    $lastTag = ([string]$last.tag).ToLowerInvariant()
    $want = $Tag.ToLowerInvariant()
    $tagIsPrevious = ($want.Length -ge 7 -and $previous.StartsWith($want))
    if ($Running -and -not $Running.ToLowerInvariant().StartsWith($lastTag)) {
        # [TheHub #63047] The one exception: the backend already runs the sha
        # this deploy replaced (a switch-back took it there) and -Tag is that
        # sha. Not a restore, which would pull and recreate both; a RESUME,
        # which the caller allows only when every container is on that sha
        # or absent (Get-RestoreResumePlan, DeployWatch.ps1).
        if ($tagIsPrevious -and $Running.ToLowerInvariant() -ceq $previous) {
            return @{ Ok = $true; Resume = $true; Sha = $previous; Deploy = [string]$last.tag; Reason = $null }
        }
        return (& $no "the running build is $($Running.Substring(0, [Math]::Min(12, $Running.Length))), not $lastTag, the most recent recorded deploy; a restore undoes only that deploy")
    }
    if (-not $tagIsPrevious) {
        return (& $no "$Tag is not $($previous.Substring(0, 12)), the sha that ran before the most recent deploy ($([string]$last.tag))")
    }
    return @{ Ok = $true; Resume = $false; Sha = $previous; Deploy = [string]$last.tag; Reason = $null }
}

function Get-RiskVerdict {
    <#
        Since D-183 this reads `/decisions/by-commit` only for
        Find-NearestScored's hint; the deploy decision is Get-RatchetVerdict.
        Four outcomes, and the caller must be able to tell all four apart:
          clean    - asked, and the answer permits a deploy
          refused  - asked, and the commit INTRODUCED an open critical or
                     high (`introduced_blocking`, D-048) - the gate's floor
          backlog  - asked, and the recommendation is no_go but the commit
                     introduced nothing blocking. Warns, proceeds (D-159)
          unjudged - asked, and NOTHING has ever scored this commit.
                     Refuses unless -Force
          unasked  - could not ask at all. Warns, proceeds (D-126)

        `unjudged` and `unasked` are separate states because they have
        different causes, different fixes and different outcomes: one means
        the gate did not score this commit (most often because a lane was
        red, so Concourse never reached the gate), the other means this host
        could not reach the platform.
    #>
    param([string]$Sha, [string]$BaseUrl, [string]$Token)

    if (-not $Token) {
        return @{
            State = "unasked"
            Reason = "$callerEnvName carries neither MYKRONOS_ADMIN_TOKEN nor MYKRONOS_VIEWER_TOKEN, so there was no credential to ask with."
        }
    }

    try {
        $answer = Invoke-RestMethod `
            -Uri "$BaseUrl/api/oracle/decisions/by-commit/$Sha" `
            -Headers @{ Authorization = "Bearer $Token" } `
            -TimeoutSec 10
    } catch {
        return @{
            State = "unasked"
            Reason = "$BaseUrl did not answer: $($_.Exception.Message)"
        }
    }

    # A backend too old to have the route, or a proxy that rewrote the path,
    # can answer 200 with something else entirely. Treated as "could not ask"
    # rather than parsed optimistically, because the optimistic reading of a
    # response with no verdict in it is a clean bill of health.
    if ($null -eq $answer -or -not ($answer.PSObject.Properties.Name -contains "found")) {
        return @{
            State = "unasked"
            Reason = "$BaseUrl answered, but not with a risk decision. Is this backend new enough to serve /api/oracle/decisions/by-commit?"
        }
    }

    if (-not $answer.found) { return @{ State = "unjudged"; Decision = $answer } }
    # The floor the gate job actually refuses on (#735, D-048), and the ONLY
    # refusal here (D-159). Only an explicit true counts. A recorded override
    # on the decision is the human call, and clears it - which is what -Force
    # records below.
    if ($answer.introduced_blocking -eq $true -and -not $answer.overridden) {
        return @{ State = "refused"; Decision = $answer; Floor = $true }
    }
    # The backlog, not this change. The gate job warns on it and passes, so
    # this script does the same: a refusal the gate never made would make
    # -Force routine, and a routine override records nothing worth reading.
    if ($answer.effective_recommendation -eq "no_go") {
        return @{ State = "backlog"; Decision = $answer }
    }
    # An allow-list, not "anything that is not no_go". A verdict this script
    # does not recognise - a null, an empty string, a word a later policy
    # introduces - must not fall through to a pass. Under a fail-open gate the
    # default branch is the one that lets things through, so the default
    # branch has to be the one that says it could not tell.
    if ($answer.effective_recommendation -in @("go", "review_recommended")) {
        return @{ State = "clean"; Decision = $answer }
    }
    return @{
        State = "unasked"
        Reason = "$BaseUrl returned a verdict this script does not recognise: '$($answer.effective_recommendation)'."
    }
}

function Format-Short {
    param([string]$Sha)
    if (-not $Sha) { return "(unknown)" }
    if ($Sha.Length -gt 12) { return $Sha.Substring(0, 12) }
    return $Sha
}

function Get-RatchetVerdict {
    <#
        THE DEPLOY RATCHET (D-183). Asks POST /api/oracle/deploy-gate whether
        $Sha may replace $Deployed, which also records the question in the
        creep ledger (TheHub #62760: the GET is read-only, and needs the admin
        token), and returns one of four states. On the stack-deploy target
        (TheHub #63477) no admin token is held, so it asks the GET, which
        judges the same and records nothing, and a deploy that raises the
        score at all is refused there (ConvertTo-UnrecordedRatchet). A run by
        hand (-AdminToken, TheHub #63619) records there too:
          allow    - the platform answered allow: true, verdict "allow"
          refused  - it answered, and refused (score raised, an introduced
                     critical or high, a disputed baseline)
          unjudged - it answered no_decision and nothing else: the gate has
                     not scored $Sha yet, so the caller may wait for it
          unasked  - it could not be asked, or answered something that is not
                     a ratchet verdict
        Only `allow` lets a deploy through. `unasked` used to warn and proceed
        (D-126); it is a refusal now, because the operator decided the gate
        fails closed. An answer is read as allow only when BOTH `allow` is
        the boolean true and `verdict` is "allow": a proxy that rewrote the
        body, or a backend too old to have the route, must not read as a pass.
    #>
    param([string]$Sha, [string]$Deployed, [string]$Repo, [string]$BaseUrl, [string]$Token)

    if (-not $Token) {
        return @{
            State = "unasked"
            Reason = "$callerEnvName carries neither MYKRONOS_ADMIN_TOKEN nor MYKRONOS_VIEWER_TOKEN, so there was no credential to ask with."
        }
    }
    $query = "repo=$([uri]::EscapeDataString($Repo))&commit=$Sha"
    if ($Deployed) { $query += "&deployed=$Deployed" }
    try {
        $answer = Invoke-RestMethod -Method $(if ($stackTarget.Remote -and -not $byHand) { "Get" } else { "Post" }) `
            -Uri "$BaseUrl/api/oracle/deploy-gate?$query" `
            -Headers @{ Authorization = "Bearer $Token" } `
            -TimeoutSec 60
    } catch {
        return @{ State = "unasked"; Reason = "$BaseUrl did not answer: $($_.Exception.Message)" }
    }
    if ($null -eq $answer -or -not ($answer.PSObject.Properties.Name -contains "allow") -or
        -not ($answer.PSObject.Properties.Name -contains "reasons")) {
        return @{
            State = "unasked"
            Reason = "$BaseUrl answered, but not with a ratchet verdict. Is this backend new enough to serve /api/oracle/deploy-gate?"
        }
    }
    if ($stackTarget.Remote -and -not $byHand) { $answer = ConvertTo-UnrecordedRatchet -Answer $answer }
    if ($answer.allow -is [bool] -and $answer.allow -and $answer.verdict -eq "allow") {
        return @{ State = "allow"; Answer = $answer }
    }
    $codes = @($answer.reasons | ForEach-Object { $_.code })
    if ($codes.Count -eq 1 -and $codes[0] -eq "no_decision") {
        return @{ State = "unjudged"; Answer = $answer; Reason = "the gate has never scored $Sha" }
    }
    return @{ State = "refused"; Answer = $answer; Reason = ($codes -join ", ") }
}

function Find-NearestScored {
    <#
        The nearest ancestor of an unjudged sha that the gate DID score, and
        what it said (#60731). Concourse scores only the newest commit that
        passed every lane, so a sha it skipped is unjudged even when main is
        green. "Nothing scored this" is then less useful than "the commit two
        before it scored go". That is the newest judgement of code this deploy
        contains. It says nothing about the commits after it, and the banner
        says so.

        Walks `git rev-list` in the checkout this script sits in and asks the
        same by-commit route for each ancestor. Stops at the first answer, and
        at the first "could not ask", because that will not get better one
        commit further back. Never throws: this only adds to a message, and a
        failure here must not change what the deploy decides.
    #>
    param([string]$Sha, [string]$BaseUrl, [string]$Token, [string]$RepoPath, [int]$Depth = 25)
    try {
        $ancestors = @(git -C $RepoPath rev-list --max-count=$($Depth + 1) $Sha 2>$null)
        $listed = ($LASTEXITCODE -eq 0)
    } catch {
        $listed = $false
    }
    if (-not $listed -or $ancestors.Count -eq 0) {
        return @{ Found = $false; Reason = "$Sha is not in the checkout at $RepoPath (git fetch?), so its ancestors could not be listed." }
    }
    $asked = 0
    foreach ($ancestor in @($ancestors | Select-Object -Skip 1)) {
        $asked++
        $answer = Get-RiskVerdict -Sha $ancestor -BaseUrl $BaseUrl -Token $Token
        if ($answer.State -eq "unasked") {
            return @{ Found = $false; Reason = "stopped asking at $($ancestor.Substring(0, 12)): $($answer.Reason)" }
        }
        if ($answer.State -eq "unjudged") { continue }
        $said = "$($answer.Decision.effective_recommendation)"
        if ($answer.State -eq "refused") { $said = "refused (it introduced an open critical or high)" }
        if ($answer.State -eq "backlog") { $said = "no_go on the backlog, nothing blocking introduced" }
        return @{ Found = $true; Sha = $ancestor; Distance = $asked; Verdict = $said;
            Score = $answer.Decision.overall_risk_score }
    }
    return @{ Found = $false; Reason = "none of the $asked commit(s) before $Sha has a risk decision." }
}

function Format-NearestScored {
    param([hashtable]$Nearest, [string]$Sha)
    if (-not $Nearest.Found) { return "Nearest scored commit: none found - $($Nearest.Reason)" }
    $short = $Nearest.Sha.Substring(0, 12)
    return ("Nearest scored commit: $short, $($Nearest.Distance) commit(s) before ${Sha}: " +
        "$($Nearest.Verdict) (score $($Nearest.Score)). It does not cover the " +
        "$($Nearest.Distance) commit(s) after it.")
}

if ($Force -and -not $ForceReason) {
    Stop-BeforeMove -Kind "usage" -Message "-Force needs -ForceReason. Overriding a refusal without recording why is the thing #60487 exists to prevent."
}
if ($ForceReason -and $ForceReason.Trim().Length -lt 10) {
    Stop-BeforeMove -Kind "usage" -Message "-ForceReason is too short to be a reason. Write the sentence someone reading the ledger in six months needs."
}
if ($Restore -and $Force) {
    Stop-BeforeMove -Kind "usage" -Message "-Restore and -Force do not combine. A restore ships only the sha the last deploy replaced, without -Force; anything else is a normal deploy."
}
# [TheHub #62424] The fast path judges one commit's digests; a restore never
# waits on a verdict, and a prefix can name two commits.
if ($Fast -and $Restore) {
    Stop-BeforeMove -Kind "usage" -Message "-Fast and -Restore do not combine. A restore ships the sha the ledger recorded, without a verdict; -Fast is for a forward deploy."
}
if ($Fast -and $Tag -cnotmatch '^[0-9a-f]{40}$') {
    Stop-BeforeMove -Kind "usage" -Message "-Fast needs the full 40-character lowercase commit sha the stored verdict names, not '$Tag'."
}
# [TheHub #62970] A forward deploy pulls the digests the publish jobs recorded
# for one commit, so it names the commit in full. Refused here, before the
# risk gate's wait. -Restore keeps its prefix: the ledger line it is bound to
# names the full sha, and that is what it looks up.
if (-not $Restore -and $Tag -cnotmatch '^[0-9a-f]{40}$') {
    Stop-BeforeMove -Kind "usage" -Message ("-Tag needs the full 40-character lowercase commit sha, not '$Tag': the deploy " +
        "pulls the digests CI's publish jobs recorded for that commit, never a tag (TheHub #62970).")
}
if ($ForceReason -and -not $Force) {
    Write-Host "-ForceReason was given without -Force; it will only be recorded if the gate actually refuses." -ForegroundColor DarkGray
}

if ($Force -and $stackTarget.Remote) {
    try { $AdminToken = Read-Host -AsSecureString -Prompt "MyKronos admin token, to FORCE this deploy (hidden)" } catch { $AdminToken = $null }
    if (-not $AdminToken -or $AdminToken.Length -eq 0) { Stop-BeforeMove -Kind "usage" -Message "No admin token was typed. $needsPerson" }
    $byHand = $true
}
$riskToken = Read-EnvValue $callerEnv "MYKRONOS_ADMIN_TOKEN"
if ($byHand) { $riskToken = [Net.NetworkCredential]::new("", $AdminToken).Password }
$riskTokenIsAdmin = [bool]$riskToken
$forced = $false
if (-not $riskToken) { $riskToken = Read-EnvValue $callerEnv "MYKRONOS_VIEWER_TOKEN" }
# What signs and verifies the ledger's `deploying` line: the platform token,
# or on the stack-deploy target (TheHub #63477) a key made only for that.
$ledgerKey = $(if ($stackTarget.Remote) { Read-EnvValue $callerEnv "MYKRONOS_LEDGER_KEY" } else { $riskToken })
# The perimeter gate's token. Only the by-commit lookup is exempt from the
# gate; recording an override is not, and without this header it answered
# 401 - so every -Force since the gate was switched on landed in the local
# ledger only, while the decision still read as un-overridden.
$gateToken = Read-EnvValue $callerEnv "MYKRONOS_GATE_TOKEN"
if ($byHand -and $PerimeterToken) { $gateToken = [Net.NetworkCredential]::new("", $PerimeterToken).Password }

# [TheHub #61046] What this deploy replaces, read before anything changes, so
# the recorder can name the range of commits it shipped - and, since D-183,
# so the ratchet can judge $Tag against what is running. Null on a first
# deploy or an image too old to carry the stamp; the recorder then reads the
# tip commit alone, and the ratchet uses the backend's own build stamp (it
# is the deployment) or refuses with baseline_unknown.
# [TheHub #63054, N6] This read is what the gate judges against. What the
# deploy REPLACES ($previousSha: the ledger's `previous`, the recorder's range,
# the switch-back's sha) is read again under the deploy lock, below: a deploy
# that ships while this run waits for the gate is what it replaces.
$runningAtGate = Get-RunningBuildSha -Quiet
if ($runningAtGate -notmatch '^[0-9a-f]{7,40}$') { $runningAtGate = $null }

# [TheHub #62904] NEVER A SILENT DOWNGRADE. A -Tag that production already
# contains (an ancestor of the running commit, and not that commit) would
# take commits out of production, and neither the ratchet (it compares
# scores, not order) nor promote's verdict stops it. The case that found it:
# Start-Here read main as A, waited for Delivery, Auto Deploy shipped B in
# the meantime, and A was still offered. Refused before anything moves,
# unless -AllowDowngrade. -Restore is not asked: it is the ledger-bound
# rollback, a downgrade by design, and ships only the sha the most recent
# deploy replaced.
#
# [TheHub #62920] Run TWICE: here, before the risk gate, and again once the
# deploy lock is held (below). The gate can wait 45 minutes, and a deploy
# that ships in that wait (Auto Deploy) can make a forward -Tag a downgrade;
# -Force overrides the ratchet's baseline_disagrees, so only the second check
# stops it. Every ledger line it writes says which check (`when`).
function Invoke-DowngradeGuard {
    <#
        [TheHub #62904, #62920] Places -Tag against the running commit and
        acts on it: refuses (Stop-BeforeMove) a downgrade or an unplaceable
        -Tag unless -AllowDowngrade, and refuses an -AllowDowngrade that
        cannot be recorded. Returns the Get-DowngradeCheck result.
          RunningRead  Get-RunningShaForDowngrade's @{ Sha; Source }
          When         before_gate | after_lock
          First        the before_gate result, for the after_lock check: when
                       production still runs the same commit and the answer
                       is the same, it says so in one line and does nothing
                       again (git's answer for two fixed commits is fixed).
    #>
    param([hashtable]$RunningRead, [string]$When, [hashtable]$First)
    $downgrade = Get-DowngradeCheck -Tag $Tag -Running $RunningRead.Sha -RepoPath (Join-Path $here "..\..")
    $tagShort = Format-Short $Tag
    $runShort = Format-Short $downgrade.Running
    if ($When -eq "after_lock" -and $First -and "$($First.Running)" -eq "$($downgrade.Running)" -and $First.State -eq $downgrade.State) {
        Write-Host "Downgrade check repeated under the deploy lock: production still runs $runShort ($($downgrade.State)), as before the risk gate." -ForegroundColor DarkGray
        return $downgrade
    }
    $moved = @()
    if ($When -eq "after_lock" -and $First -and "$($First.Running)" -ne "$($downgrade.Running)") {
        $moved = @("Production moved while this run waited: it ran $(Format-Short $First.Running) at the first check, before the risk gate, and runs $runShort now, under the deploy lock.")
        Write-Host $moved[0] -ForegroundColor Yellow
    }
    if ($RunningRead.Sha -and $RunningRead.Source -ne "docker exec") {
        Write-Host "The running commit $runShort was read with $($RunningRead.Source)." -ForegroundColor Yellow
    }
    switch ($downgrade.State) {
        "no_running" {
            Write-Host ("No running mykronos-backend to read MYKRONOS_BUILD_SHA from, so the downgrade check skipped: " +
                "nothing runs to downgrade from.") -ForegroundColor DarkGray
        }
        "diverged" {
            Write-Host ("$tagShort and the running $runShort are on different lines of history (neither contains the other): " +
                "not a downgrade by ancestry. The ratchet judges it.") -ForegroundColor Yellow
        }
        { $_ -in @("downgrade", "unknown") } {
            $isDowngrade = ($downgrade.State -eq "downgrade")
            if ($AllowDowngrade) {
                $allowed = $(if ($isDowngrade) {
                        "DOWNGRADE ALLOWED (-AllowDowngrade): production already contains $tagShort; deploying it takes the $($downgrade.Behind) commit(s) after it, up to $runShort, out of production. The ratchet still judges it."
                    } else {
                        "DOWNGRADE NOT RULED OUT, ALLOWED (-AllowDowngrade): $($downgrade.Reason). The ratchet still judges it."
                    })
                Write-Host $allowed -ForegroundColor Yellow
                # [TheHub #62920] Checked, like an override: an allowed
                # downgrade nobody can find afterwards is an unrecorded one.
                $recorded = Write-RiskLedger @{ event = "downgrade_allowed"; tag = $Tag; state = $downgrade.State; when = $When;
                    source = $RunningRead.Source; deployed = $downgrade.Running; behind = $downgrade.Behind; reason = $downgrade.Reason }
                if (-not $recorded) {
                    Stop-BeforeMove -Kind "downgrade_unrecorded" -Message ("The -AllowDowngrade could not be recorded, so it does not happen. " +
                        "Nothing has been pulled. Fix $riskLedger and re-run.")
                }
            } elseif ($isDowngrade) {
                Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "downgrade"; kind = "downgrade_refused"; when = $When;
                    source = $RunningRead.Source; deployed = $downgrade.Running; behind = $downgrade.Behind } | Out-Null
                Stop-BeforeMove -Kind "downgrade_refused" -Message ((@(
                            "DOWNGRADE REFUSED - production already contains ${tagShort}: it is an ancestor of $runShort, the commit mykronos-backend runs, $($downgrade.Behind) commit(s) behind it."
                        ) + $moved + @(
                            "Deploying it would take those commits out of production. The usual cause is a stale offer: main was read, then a newer main shipped.",
                            "Nothing has been pulled.",
                            ""
                        ) + $(if ($stackTarget.Remote) { @(
                            "To put back the pair that ran before this one, without asking the ratchet:",
                            "  .\Deploy-ByHand.ps1 -Action Back -Reason ""<why>"""
                        ) } else { @(
                            "To roll back on purpose (the ratchet still judges it):",
                            "  .\deploy.ps1 -Tag $Tag -AllowDowngrade",
                            "After a failed deploy, -Restore ships the sha that deploy replaced without asking the ratchet."
                        ) })) -join [Environment]::NewLine)
            } else {
                Write-RiskLedger @{ event = "refused"; tag = $Tag; state = $downgrade.State; kind = "downgrade_unverified"; when = $When;
                    source = $RunningRead.Source; deployed = $downgrade.Running; reason = $downgrade.Reason } | Out-Null
                Stop-BeforeMove -Kind "downgrade_unverified" -Message ((@(
                            "DOWNGRADE NOT RULED OUT - could not tell whether production ($runShort) already contains ${tagShort}: $($downgrade.Reason)."
                        ) + $moved + @(
                            "Nothing has been pulled.",
                            "",
                            "Fix the checkout (git fetch origin) and re-run, or, if $tagShort is meant to ship whatever runs:",
                            "  .\deploy.ps1 -Tag $Tag $(if ($stackTarget.Remote) { '-Fast ' })-AllowDowngrade"
                        )) -join [Environment]::NewLine)
            }
        }
        default {
            if ($AllowDowngrade) {
                Write-Host "-AllowDowngrade was passed but $tagShort is not older than what runs ($runShort); there was nothing to allow." -ForegroundColor DarkGray
            }
        }
    }
    return $downgrade
}
$downgradeFirst = $null
if (-not $Restore) {
    # [TheHub #62920] F3: a stopped backend falls back to the docker inspect
    # read above ($runningAtGate), so it is still checked.
    $downgradeFirst = Invoke-DowngradeGuard -RunningRead (Get-RunningShaForDowngrade -Inspected $runningAtGate) -When "before_gate"
}

# Repeated as the very last line of the run. The banner below scrolls away
# behind a pull, a health wait and a briefing; this does not.
$riskSummary = ""

# [TheHub #62970] Defined here, outside the -Fast block below: its refusal is
# the path without -Fast's and -Restore's (AutoDeploy.Tests.ps1 pins the
# -Fast block's own refusals).
function Get-PublishRecord {
    <#
        [TheHub #62970] The digests CI's publish jobs recorded for -Sha
        (Get-PublishedDigest, DeployVerdict.ps1): what a deploy without -Fast
        and a -Restore pull, instead of the tag. Anything but clean is
        recorded and refused before anything moves (`digest_unverified`),
        -Force or not: -Force overrides the ratchet's judgement of a commit,
        not which bytes ship as that commit.
          Path   tag | restore, for the ledger line
    #>
    param([string]$Sha, [string]$Path, [string]$Deployed)
    . (Join-Path $here "DeployVerdict.ps1")
    $record = Get-PublishedDigest -Sha $Sha
    if ($record.State -ne "clean") {
        Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "digest"; kind = "digest_unverified"; path = $Path;
            publish_state = $record.State; publish_kind = $record.Kind; reason = $record.Detail; deployed = $Deployed } | Out-Null
        Stop-BeforeMove -Kind "digest_unverified" -Message ((@(
                    "NO PUBLISH RECORD - $($record.State)/$($record.Kind) for $(Format-Short $Sha).",
                    $record.Detail,
                    "",
                    "The deploy pulls only the digests publish-backend and publish-frontend's kaniko steps printed for the",
                    "commit, never a tag: the registry takes anonymous pushes, so a tag names whatever was pushed last.",
                    "Nothing has been pulled. Wait for the publish jobs (pending), or check Concourse at $($script:ConcourseReadBase)."
                )) -join [Environment]::NewLine)
    }
    Write-Host "Publish record: $($record.Build) pushed $(Format-Short $Sha) as backend $($record.Backend), frontend $($record.Frontend)." -ForegroundColor DarkGray
    return $record
}
$published = $null

# [TheHub #62424] THE STORED VERDICT, read before the ratchet and before
# anything moves. Only `clean` proceeds: a missing verdict, one that names
# another digest, one Concourse is still computing, or a Concourse that
# cannot be read all refuse here, and nothing waits. The way back (the
# running containers' image ids) is read under the deploy lock, below.
$fastVerdict = $null
$switchBack = $null
$previousFrontendSha = $null
if ($Fast) {
    . (Join-Path $here "DeployVerdict.ps1")
    . (Join-Path $here "DeployWatch.ps1")
    $fastVerdict = Get-DeployVerdict -Sha $Tag
    if ($fastVerdict.State -ne "clean") {
        Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "digest"; kind = "digest_unverified"; path = "fast";
            verdict_state = $fastVerdict.State; verdict_kind = $fastVerdict.Kind; reason = $fastVerdict.Detail;
            deployed = $runningAtGate } | Out-Null
        Stop-BeforeMove -Kind "digest_unverified" -Message ((@(
                    "NO STORED VERDICT - $($fastVerdict.State)/$($fastVerdict.Kind) for $Tag.",
                    $fastVerdict.Detail,
                    "",
                    "-Fast deploys only the digests promote's deploy-verdict step named and CI's kaniko steps pushed.",
                    "Nothing has been pulled. Wait for promote (pending), or deploy without -Fast to wait for the gate."
                )) -join [Environment]::NewLine)
    }
    Write-Host "Deploy verdict: green for $Tag from $($fastVerdict.Build): backend $($fastVerdict.Backend), frontend $($fastVerdict.Frontend)." -ForegroundColor DarkGray
    if ($PSBoundParameters.ContainsKey("GateWaitMinutes") -and $GateWaitMinutes -gt 0) {
        Write-Host "-GateWaitMinutes $GateWaitMinutes is not a wait with -Fast: the verdict was stored after staging, and the ratchet is asked once." -ForegroundColor DarkGray
    }
    $GateWaitMinutes = 0
}

if ($Restore) {
    # D-183, operator decision 2026-11-15: "Allow restore of the prior sha".
    # The ratchet is not asked: the backend that answers it may be the thing
    # that just failed. Only the sha the ledger says the last deploy replaced.
    $target = Get-RestoreTarget -Tag $Tag -Key $ledgerKey -Running $runningAtGate
    if (-not $target.Ok) {
        Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "restore"; kind = "restore_refused";
            reason = $target.Reason; deployed = $runningAtGate } | Out-Null
        Stop-BeforeMove -Kind "restore_refused" -Message ("RESTORE REFUSED - $($target.Reason). " +
            "A restore ships only the sha the most recent deploy replaced, as its ledger line recorded it. " +
            "Nothing has been pulled.")
    }
    $restoreEntry = @{ event = "restore"; tag = $Tag; restores = $target.Sha;
        failed_deploy = $target.Deploy; deployed = $runningAtGate }
    if ($target.Resume) {
        # [TheHub #63047] Incident #37835: a switch-back put the backend back
        # on $target.Sha and left mykronos-frontend created. The backend no
        # longer runs the failed deploy's sha, so a restore had nothing to
        # undo and refused, and the UI stayed down. Resume instead, but only
        # when every container is on $target.Sha or absent: never forward,
        # never a third sha. Checked here, before anything moves, and again
        # under the lock.
        # [TheHub #63047, review F3] -NoStart means "stage it, start nothing".
        # A resume stages nothing (no pull, no tag): it only starts, so with
        # -NoStart it would write a restore line, do nothing and exit 0, which
        # reads as a restore that worked. Refused, before anything is written.
        if ($NoStart) {
            Stop-BeforeMove -Kind "usage" -Message ("-Restore -NoStart cannot be a resume: the backend carries $(Format-Short $target.Sha), " +
                "so there is nothing to pull or stage, and a resume only starts containers. Run it without -NoStart, or leave the containers as they are.")
        }
        . (Join-Path $here "DeployWatch.ps1")
        $resumePlan = Read-RestoreResumePlan -Previous $target.Sha
        $backendBox = @($resumePlan.Boxes | Where-Object { $_.Name -eq "mykronos-backend" })[0]
        $backendNow = $(if ($backendBox -and $backendBox.Exists) { "the backend carries it ($($backendBox.State))" } else { "the backend is absent" })
        Write-Host "Restore of $(Format-Short $target.Sha): $backendNow. Containers: $(Format-ContainerBox -Boxes $resumePlan.Boxes)." -ForegroundColor Yellow
        if (-not $resumePlan.Ok) {
            Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "restore"; kind = "restore_refused";
                reason = $resumePlan.Reason; deployed = $runningAtGate; resume = $true } | Out-Null
            Stop-BeforeMove -Kind "restore_refused" -Message ("RESTORE REFUSED - the backend carries $(Format-Short $target.Sha), " +
                "the sha the deploy of $(Format-Short $target.Deploy) replaced, so this could only resume it, and it cannot: " +
                "$($resumePlan.Reason). Nothing has been pulled or started.")
        }
        $restoreEntry["kind"] = "restore_resume"
        $restoreEntry["start"] = @($resumePlan.Start)
        $restoreEntry["recreate"] = @($resumePlan.Recreate)
    } else {
        # [TheHub #62970] A restore pulls the recorded sha's images, so it
        # pulls them by the digests its publish jobs recorded, like a forward
        # deploy: the full sha from the ledger, whatever prefix -Tag gave.
        $published = Get-PublishRecord -Sha $target.Sha -Path "restore" -Deployed $runningAtGate
        $restoreEntry["backend_digest"] = $published.Backend
        $restoreEntry["frontend_digest"] = $published.Frontend
        $restoreEntry["publish_build"] = $published.Build
    }
    $recorded = Write-RiskLedger $restoreEntry
    if (-not $recorded) {
        Stop-BeforeMove -Kind "restore_unrecorded" -Message "The restore could not be recorded, so it does not happen. Fix $riskLedger and re-run."
    }
    $riskSummary = ("Risk gate: not asked - RESTORE of $(Format-Short $target.Sha), the sha the deploy of " +
        "$(Format-Short $target.Deploy) replaced (D-183, operator decision 2026-11-15).")
    if ($target.Resume) {
        $toStart = $(if (@($resumePlan.Start).Count) { @($resumePlan.Start) -join ', ' } else { 'nothing' })
        $toRecreate = $(if (@($resumePlan.Recreate).Count) { @($resumePlan.Recreate) -join ', ' } else { 'nothing' })
        $riskSummary = ("Risk gate: not asked - RESTORE RESUME (kind=restore_resume) of $(Format-Short $target.Sha), " +
            "which the backend carries: start $toStart, recreate $toRecreate; nothing is pulled (D-183, TheHub #63047).")
    }
    Write-Host $riskSummary -ForegroundColor Yellow
} else {

$verdict = Get-RatchetVerdict -Sha $Tag -Deployed $runningAtGate -Repo $Repo -BaseUrl $PlatformUrl -Token $riskToken

# #735: "no decision yet" is usually "the gate has not run yet". Wait for it,
# bounded, and say so - a silent 30-minute pause reads as a hang.
if ($verdict.State -eq "unjudged" -and $GateWaitMinutes -gt 0) {
    Write-Host ("No risk decision for $Tag yet. The gate runs after every scan lane, " +
        "about 30 minutes after Delivery. Waiting up to $GateWaitMinutes minutes " +
        "(-GateWaitMinutes 0 skips; Ctrl+C stops with nothing pulled).") -ForegroundColor Yellow
    $waitStart = Get-Date
    $deadline = $waitStart.AddMinutes($GateWaitMinutes)
    $lastReport = 0
    $missed = 0
    # "unasked" here is one poll that went unanswered, not an unreachable
    # platform: the first ask, above, was answered. On 2026-10-15 a single poll
    # 40 minutes into the wait took longer than its 10 s timeout, the loop
    # ended on it, and 9a2eec4 shipped as COULD NOT ASK while its gate was
    # minutes from deciding. A miss keeps waiting; a deadline that passes on
    # a miss is "could not ask", which is a refusal since D-183.
    while ($verdict.State -in @("unjudged", "unasked") -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 30
        $verdict = Get-RatchetVerdict -Sha $Tag -Deployed $runningAtGate -Repo $Repo -BaseUrl $PlatformUrl -Token $riskToken
        if ($verdict.State -eq "unasked") {
            $missed++
            if ($missed -eq 1 -or $missed % 10 -eq 0) {
                Write-Host "  a poll went unanswered ($missed so far): $($verdict.Reason) Still waiting." -ForegroundColor DarkYellow
            }
            continue
        }
        $waitedMinutes = [int][math]::Floor(((Get-Date) - $waitStart).TotalMinutes)
        if ($verdict.State -eq "unjudged" -and $waitedMinutes -ge $lastReport + 5) {
            $lastReport = $waitedMinutes
            Write-Host "  still waiting for the gate: $waitedMinutes of $GateWaitMinutes minutes" -ForegroundColor DarkGray
        }
    }
}
$answer = $verdict.Answer

if ($verdict.State -eq "allow") {
    # One line. No banner, no pause. The quiet path has to be quiet, or the
    # loud paths stop meaning anything.
    $note = ("Risk gate: allow for $Tag over $(Format-Short $answer.deployed_sha) " +
        "(score $($answer.baseline_score) -> $($answer.candidate_score), " +
        "$(@($answer.reasons | ForEach-Object { $_.code }) -join ', '), " +
        "latched $($answer.latch.latched), policy $($answer.policy_version), asked $PlatformUrl).")
    # Fixes the scans already show but reconciliation has not closed (two
    # missed scans) are not credited yet; said so nobody re-deploys to chase it.
    if ($answer.PSObject.Properties.Name -contains "fix_credit_pending" -and [int]$answer.fix_credit_pending -gt 0) {
        $note += " Fix credit pending: $($answer.fix_credit_pending) finding(s) close on their second missed scan; no need to re-deploy for it."
    }
    $color = if ([double]$answer.candidate_score -lt [double]$answer.no_go_threshold) { "DarkGray" } else { "Yellow" }
    Write-Host $note -ForegroundColor $color
    $riskSummary = $note
    Write-RiskLedger @{ event = "checked"; tag = $Tag; state = "allow"; deployed = $answer.deployed_sha;
        candidate_score = $answer.candidate_score; baseline_score = $answer.baseline_score;
        codes = @($answer.reasons | ForEach-Object { $_.code }); latched = $answer.latch.latched } | Out-Null
    if ($Force) {
        Write-Host "-Force was passed but the ratchet did not refuse $Tag; there was nothing to override." -ForegroundColor DarkGray
    }
    if ($byHand) {
        Write-Host "Score $($answer.baseline_score) -> $($answer.candidate_score) (rise $($answer.score_delta); $($answer.accepted_creep) of $($answer.tolerance) already spent)."
        foreach ($why in @($answer.reasons)) { Write-Host "  [$($why.code)] $($why.message)" }
        Confirm-ByHand "Deploy $Tag over $(Format-Short $answer.deployed_sha) now?"
    }
} else {
    # Everything that is not an explicit allow refuses (D-183 (c)): a refusal,
    # a commit nothing scored, and a platform that could not be asked.
    $lines = @()
    $kind = "risk_refused"
    $heading = "REFUSED"
    switch ($verdict.State) {
        "unjudged" {
            $kind = "risk_not_judged"
            $heading = "NOT JUDGED"
            $nearest = Find-NearestScored -Sha $Tag -BaseUrl $PlatformUrl -Token $riskToken `
                -RepoPath (Join-Path $here "..\..")
            $waited = $(if ($GateWaitMinutes -gt 0) { "Waited $GateWaitMinutes minutes for the gate to answer." } else { "Did not wait for the gate (-GateWaitMinutes 0)." })
            $lines = @(
                "NOT JUDGED - the risk gate has never scored $Tag.",
                $waited,
                "",
                "Concourse scores only a commit that passed every lane, so the usual cause",
                "is a red lane (unit, lint-and-types) for this sha.",
                "",
                (Format-NearestScored -Nearest $nearest -Sha $Tag),
                "",
                "What to do:",
                "  * Wait. The gate answers about 30 minutes after Delivery goes",
                "    green; re-run, or pass a larger -GateWaitMinutes.",
                "  * Or deploy the last green sha - the newest one the gate DID score:",
                $(if ($nearest.Found) { "      .\$(if ($stackTarget.Remote) { 'Deploy-ByHand.ps1 -Action Deploy' } else { 'deploy.ps1' }) -Tag $($nearest.Sha)   ($($nearest.Verdict))" } else { "      (none found above; check the lanes for the newest green head)" })
            )
        }
        "unasked" {
            $kind = "risk_unasked"
            $heading = "COULD NOT ASK"
            $lines = @(
                "COULD NOT ASK - the deploy ratchet did not answer for $Tag.",
                $verdict.Reason,
                "",
                "No risk decision was consulted, and since D-183 that is a refusal, not a",
                "pass: the gate fails closed."
            )
            if (-not $stackTarget.Remote) {
                $lines += @(
                    "If the platform itself is what is broken (Vault sealed, the backend down),",
                    "fix it, or deploy the fix with -Force and a reason; the override is",
                    "recorded before anything is pulled."
                )
            }
        }
        default {
            $lines = @("REFUSED - the deploy ratchet refused $Tag over $(Format-Short $answer.deployed_sha) (D-183).") +
                @($answer.reasons | ForEach-Object { "  [$($_.code)] $($_.message)" }) + @(
                "",
                "Score $($answer.baseline_score) running -> $($answer.candidate_score) for $Tag (tolerance $($answer.tolerance) in total, already spent $($answer.accepted_creep), No-Go $($answer.no_go_threshold)), latched $($answer.latch.latched).",
                "Introduced: $(($answer.introduced | ConvertTo-Json -Compress)); fixed: $(($answer.fixed | ConvertTo-Json -Compress)).",
                "Repository $($answer.repo_full_name), policy $($answer.policy_version), range of $(@($answer.range_commits).Count) commit(s)."
            )
        }
    }
    $codes = @()
    if ($answer) { $codes = @($answer.reasons | ForEach-Object { $_.code }) }
    $decisionId = $(if ($answer -and $answer.candidate_decision) { $answer.candidate_decision.decision_id } else { $null })

    if (-not $Force) {
        $refusal = $lines + @(
            "",
            "Nothing has been pulled.",
            ""
        )
        if ($stackTarget.Remote) {
            $refusal += Get-NextStepText -Verdict $verdict -Blocker (Get-ForceBlocker -Verdict $verdict -Pair $null -AnswerOnly)
        } else {
            $refusal += @(
                "To deploy it anyway (the operator only - agents never pass -Force):",
                "  .\deploy.ps1 -Tag $Tag -Force -ForceReason ""<why this ships despite the refusal>""",
                "",
                "The reason is written to deploy-risk-log.jsonl and, with an admin token,",
                "recorded against the decision itself."
            )
        }
        # A refusal is recorded too. The ledger is meant to answer "what did
        # this host do about risk", and a refusal followed minutes later by a
        # -Force is the pattern worth being able to see.
        Write-RiskLedger @{ event = "refused"; tag = $Tag; state = $verdict.State; kind = $kind;
            codes = $codes; reason = $verdict.Reason; deployed = $runningAtGate;
            candidate_score = $(if ($answer) { $answer.candidate_score } else { $null });
            baseline_score = $(if ($answer) { $answer.baseline_score } else { $null });
            decision_id = $decisionId } | Out-Null
        Stop-BeforeMove -Kind $kind -Message ($refusal -join [Environment]::NewLine)
    }

    if ($byHand) {
        $pair = Get-StackDeployWayBack -Target $stackTarget
        $blocker = Get-ForceBlocker -Verdict $verdict -Pair $pair
        if ($blocker) {
            Write-RiskLedger @{ event = "refused"; tag = $Tag; state = $verdict.State; kind = "force_refused"; codes = $codes
                reason = $blocker; force_reason = $ForceReason; deployed = $runningAtGate } | Out-Null
            Stop-BeforeMove -Kind "force_refused" -Message (($lines + @("", "NOT FORCED: $blocker.",
                        "-Force passes a raised score and nothing else. Nothing has been pulled.") +
                    (Get-NextStepText -Verdict $verdict -Blocker $blocker)) -join [Environment]::NewLine)
        }
        foreach ($line in $lines) { Write-Host $line -ForegroundColor Yellow }
        Confirm-ByHand "Deploy $Tag although the ratchet refused it?"
        Confirm-ByHand "FORCE it, recorded with your reason '$ForceReason'?"
        $forced = $true
    }

    Write-RiskBanner -Color Red -Heading "OVERRIDDEN - SHIPPING A SHA THE RATCHET DID NOT ALLOW ($heading)" `
        -Lines ($lines + @("", "Reason given: $ForceReason"))

    # Recorded BEFORE the pull. If this cannot be written the deploy does not
    # happen: an override whose reason exists only in a console buffer is an
    # unrecorded exception wearing the word "recorded".
    $recorded = Write-RiskLedger @{ event = "override"; tag = $Tag; state = $verdict.State; kind = $kind;
        codes = $codes; deployed = $runningAtGate; decision_id = $decisionId; reason = $ForceReason
        candidate_score = $(if ($answer) { $answer.candidate_score } else { $null }); baseline_score = $(if ($answer) { $answer.baseline_score } else { $null }) }
    if (-not $recorded) {
        Stop-BeforeMove -Kind "override_unrecorded" -Message "The override could not be recorded, so it is not an override. Fix $riskLedger and re-run."
    }
    Write-Host "Override recorded in $riskLedger" -ForegroundColor Yellow

    # Best effort, and said out loud either way. The platform is the right
    # home for this record, but it is also the thing most likely to be down
    # during the deploy that needed forcing - which is exactly why the local
    # ledger above is the one the deploy depends on.
    $pushed = "not attempted (no decision to record it against)"
    if ($riskTokenIsAdmin -and $decisionId) {
        try {
            Invoke-RestMethod -Method Post `
                -Uri "$PlatformUrl/api/oracle/decisions/$decisionId/override" `
                -Headers $(if ($gateToken) {
                    @{ Authorization = "Bearer $riskToken"; "X-Hub-Token" = $gateToken }
                } else {
                    @{ Authorization = "Bearer $riskToken" }
                }) `
                -ContentType "application/json" `
                -Body (@{ reason = "Deployed by deploy.ps1 -Force over the deploy ratchet ($(($codes + @($verdict.State)) -join ', ')): $ForceReason"; accepted_recommendation = "go" } | ConvertTo-Json) `
                -TimeoutSec 10 | Out-Null
            $pushed = "recorded on the platform"
            Write-Host "Override also recorded against decision $decisionId." -ForegroundColor Yellow
        } catch {
            $pushed = "local ledger only ($($_.Exception.Message))"
            Write-Host "Could not record the override on the platform: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    } elseif ($decisionId) {
        $pushed = "local ledger only (no admin token on this host)"
    }
    $riskSummary = "Risk gate: OVERRIDDEN - $Tag was $heading ($(($codes + @($verdict.Reason)) -join ', ')) and shipped with -Force ($pushed). Reason: $ForceReason"
    Start-Sleep -Seconds 5
}
}  # end of: not a restore

# [TheHub #61610] ONE DEPLOY AT A TIME. Taken here, after the risk gate and
# before the first pull: the gate is read-only and can wait 45 minutes, and
# everything from the pull on changes the host. A hand deploy and the
# scheduled one (Watch-AutoDeploy.ps1) share this lock; the watcher holds it
# for its whole attempt and passes its token down, so this run proceeds under
# it. Exit 75 is "another deploy holds the lock", the same code TheHub's
# deploy.sh uses. Nothing has been pulled when it fires.
. (Join-Path $here "DeployLock.ps1")
$deployLock = Enter-MykronosDeployLock -Holder "deploy.ps1 -Tag $Tag"
if (-not $deployLock.Acquired) {
    Write-Host ("Another MyKronos deploy holds $($deployLock.Path) (" +
        (Format-MykronosDeployLockOwner $deployLock.Owner) + "). Nothing has been pulled.") -ForegroundColor Red
    Write-Host "If nothing is running, remove that directory and re-run." -ForegroundColor Red
    Stop-BeforeMove -Kind "lock_held" -ExitCode 75
}
# The rest of the script runs inside this try, unindented to keep the diff
# readable; the matching finally is the last line of the file.
try {

# [TheHub #62920] F2: THE DOWNGRADE CHECK AGAIN, under the lock and before
# anything moves. No deploy can ship between here and this run's pull, so
# what it reads now is what this run replaces. A refusal here leaves through
# the finally, which releases the lock.
if (-not $Restore) {
    $null = Invoke-DowngradeGuard -RunningRead (Get-RunningShaForDowngrade -Fresh) -When "after_lock" -First $downgradeFirst
}

# [TheHub #63054, N6] WHAT THIS DEPLOY REPLACES, AND THE WAY BACK, read under
# the lock: no deploy can ship between here and this run's pull. Read before
# the gate (as they were), a deploy that shipped during its 45-minute wait
# would be what runs, and this run's ledger line, recorder range and
# switch-back would all name the one before it.
$previousSha = Get-RunningBuildSha -Quiet
if ($previousSha -notmatch '^[0-9a-f]{7,40}$') { $previousSha = $null }
if ($Fast) {
    # [TheHub #62424] The image ids the running containers use, kept for the
    # switch-back. Without them, or without the running stamp to confirm a
    # switch-back by, a fast deploy could not undo itself, so it does not start.
    if ($stackTarget.Remote) {
        # [TheHub #63477] On the stack host the way back is the pair each
        # service runs and is pinned to, from `status`, and the previous sha
        # is that pair's: one read, so the ledger, the switch-back and what
        # runs cannot name two different deploys.
        $whyNot = @{}
        $switchBack = Get-StackDeployWayBack -Target $stackTarget -Why $whyNot
        if (-not $switchBack) {
            # A call running there now is a wait; anything else needs a look.
            $noWay = $(if ($whyNot.Kind -eq "busy") { "stack_busy" } else { "no_way_back" })
            $why = "$($whyNot.Kind): $($whyNot.Detail)"
            Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "digest"; kind = $noWay; path = "fast"; target = "stack-deploy"
                reason = $why; deployed = $previousSha } | Out-Null
            Stop-BeforeMove -Kind $noWay -Message ("The stack host names no pair to go back to ($why). Nothing was deployed. " +
                "Drift is a service that runs something other than its pin: read 'status' for both, and settle it at the host first.")
        }
        $previousSha = $switchBack.BackendSha
        $previousFrontendSha = $switchBack.FrontendSha
        # [TheHub #63619] The person said y to a judgement against one running
        # commit. If that is not what runs now, the y was about something else.
        if ($byHand -and ($previousSha -cne "$($answer.deployed_sha)" -or ($forced -and $previousFrontendSha -cne $previousSha))) {
            $why = "the ratchet judged against $($answer.deployed_sha); the backend runs $previousSha and the frontend $previousFrontendSha"
            Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "digest"; kind = "running_moved"; reason = $why; deployed = $previousSha } | Out-Null
            Stop-BeforeMove -Kind "running_moved" -Message "Not deployed: $why. Nothing was deployed. Run this again."
        }
    } else {
    $switchBack = Get-SwitchBackImage
    # [TheHub #63047, D2] The frontend's own stamp before the swap: the
    # switch-back confirms the frontend by it, not by the backend's sha.
    $previousFrontendSha = Get-ContainerStamp -Name "mykronos-frontend"
    }
    if (-not $switchBack -or -not $previousSha) {
        $why = $(if (-not $switchBack) { "the running containers' image ids could not be read" } else { "the running backend reports no build sha to confirm a switch-back by" })
        Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "digest"; kind = "no_way_back"; path = "fast";
            reason = $why; deployed = $previousSha } | Out-Null
        Stop-BeforeMove -Kind "no_way_back" -Message ("-Fast keeps the running images as its way back, and $why. " +
            "Nothing has been pulled. Deploy without -Fast (a first deploy on an empty host), or fix the stack first.")
    }
} elseif (-not $Restore) {
    # [TheHub #62970] Read under the lock, after the risk gate's wait, so a
    # publish job that was still running when this run started has finished,
    # and nothing it pushes later is what this run pulls.
    $published = Get-PublishRecord -Sha $Tag -Path "tag" -Deployed $previousSha
}

# What this deploy replaces, recorded BEFORE the pull and signed, so a
# rollback can restore exactly that sha without asking the ratchet (D-183,
# -Restore). A restore writes none: it must never make the failed sha
# restorable. If the line cannot be written the deploy does not happen, for
# the same reason an override that cannot be recorded does not: an
# unattended deploy that then fails health could not be rolled back.
if (-not $Restore) {
    $deployingNonce = [guid]::NewGuid().ToString("N")
    $deployingMac = $null
    if (-not $ledgerKey) {
        Write-Host ("No platform token in backend/.env: this deploy's ledger line cannot be signed, " +
            "so it cannot be restored with -Restore if it fails; a rollback will need -Force.") -ForegroundColor Yellow
    } else {
        $deployingMac = Get-LedgerMac -Key $ledgerKey -Text (Get-DeployingMacText -DeployTag $Tag -Previous ([string]$previousSha) -Nonce $deployingNonce)
    }
    $deployingEntry = @{ event = "deploying"; tag = $Tag; previous = $previousSha;
        nonce = $deployingNonce; mac = $deployingMac }
    if ($Fast) {
        # [TheHub #62424] What the fast path ships and what it would switch
        # back to. Not under the MAC: -Restore reads tag and previous only.
        $deployingEntry["path"] = "fast"
        $deployingEntry["backend_digest"] = $fastVerdict.Backend
        $deployingEntry["frontend_digest"] = $fastVerdict.Frontend
        $deployingEntry["verdict_build"] = $fastVerdict.Build
        $deployingEntry["switch_back_backend"] = $switchBack.Backend
        $deployingEntry["switch_back_frontend"] = $switchBack.Frontend
        if ($stackTarget.Remote) {
            $deployingEntry["target"] = "stack-deploy"
            # What each service ran, and the host's own newest call there:
            # BACK follows these ids, so it can only name what really ran.
            $deployingEntry["before"] = $switchBack.Before
            # [TheHub #63619] The pair this deploy replaces, signed, so
            # Deploy-ByHand.ps1 -Action Back can put exactly it back without
            # asking anyone. Both services on one commit, or no such line.
            if ($ledgerKey -and $previousFrontendSha -ceq $previousSha) {
                $deployingEntry["pair_mac"] = Get-LedgerMac -Key $ledgerKey -Text (Get-PairMacText -Entry $deployingEntry)
            }
        }
    } else {
        # [TheHub #62970] What this deploy pulls. Not under the MAC either.
        $deployingEntry["backend_digest"] = $published.Backend
        $deployingEntry["frontend_digest"] = $published.Frontend
        $deployingEntry["publish_build"] = $published.Build
    }
    $recorded = Write-RiskLedger $deployingEntry
    if (-not $recorded) {
        Stop-BeforeMove -Kind "deploy_unrecorded" -Message "The deploy could not record what it replaces, so it could not be restored if it fails. Fix $riskLedger and re-run."
    }
}

# [TheHub #63477] THE STACK HOST'S SWAP. Its own block, ending in `return`,
# so nothing after it (the pull, the App key, Vault, compose) runs for the
# stack-deploy target. The tool checks both services (a refusal there moves
# nothing), deploys the backend, then the frontend, each by the digest the
# verdict names, and watches each itself. A frontend that fails puts the
# backend back on the pair it ran before (Invoke-StackDeployRelease).
if ($Fast -and $stackTarget.Remote) {
    $swapAt = Get-Date
    $toSwap = [int][math]::Floor(($swapAt - $calledAt).TotalSeconds)
    Write-Host "DEPLOY-TIMING to_swap_s=$toSwap (from the call to the first stack-deploy check)" -ForegroundColor Cyan
    Write-Host "Asking the stack host ($($stackTarget.Kind), ssh alias $($stackTarget.Alias)) to check, then deploy, backend then frontend..." -ForegroundColor Cyan
    $release = Invoke-StackDeployRelease -Target $stackTarget -Sha $Tag -BackendDigest $fastVerdict.Backend `
        -FrontendDigest $fastVerdict.Frontend -WayBack $switchBack `
        -OnCall { param($sent) $sent["event"] = "stack_call"; $sent["tag"] = $Tag; $sent["nonce"] = $deployingNonce; Write-RiskLedger $sent }
    $stackSteps = @($release.Steps)
    Write-RiskLedger @{ event = "stack_deploy"; tag = $Tag; path = "fast"; target = "stack-deploy"; outcome = $release.Outcome
        kind = $release.Kind; detail = $release.Detail; steps = $stackSteps } | Out-Null
    switch ($release.Outcome) {
        "refused" { Stop-BeforeMove -Kind "stack_refused" -Message "The stack host refused $Tag before anything moved: $($release.Detail)" }
        "busy" { Stop-BeforeMove -Kind "stack_busy" -Message "The stack host is running another deploy: $($release.Detail)" }
        "unreachable" { Stop-BeforeMove -Kind "stack_unreachable" -Message "The stack host's deploy tool could not be asked: $($release.Detail)" }
        "held" { }
        "superseded" {
            Write-RiskLedger @{ event = "superseded"; tag = $Tag; path = "fast"; target = "stack-deploy"; detail = $release.Detail } | Out-Null
            if ($riskSummary) { Write-Host $riskSummary }
            Write-DeployResult -Outcome "superseded" -Kind $release.Kind
            throw ("WATCH SUPERSEDED on the stack host: $($release.Detail). Someone else replaced a digest during its watch; " +
                "nothing more was deployed, switched back or recorded.")
        }
        "switched_back" {
            Write-RiskLedger @{ event = "switch_back"; tag = $Tag; path = "fast"; target = "stack-deploy"; reason = $release.Kind
                detail = $release.Detail; restored = $previousSha; ok = $true } | Out-Null
            if ($riskSummary) { Write-Host $riskSummary }
            Write-DeployResult -Outcome "switched_back" -Kind $release.Kind -SwitchBackOk $true
            throw ("SWITCHED BACK on the stack host after $($release.Kind): $($release.Detail). $Tag is not running; " +
                "the deploy-risk-log.jsonl line says why.")
        }
        default {
            Write-RiskLedger @{ event = "switch_back"; tag = $Tag; path = "fast"; target = "stack-deploy"; reason = $release.Kind
                detail = $release.Detail; restored = $previousSha; ok = $false } | Out-Null
            if ($riskSummary) { Write-Host $riskSummary }
            Write-DeployResult -Outcome "switch_back_failed" -Kind $release.Kind -SwitchBackOk $false
            throw ("SWITCH-BACK FAILED on the stack host after $($release.Kind): $($release.Detail). A person is needed: " +
                "read 'status' for both services. If each runs its pin, put $previousSha back with " +
                "-Tag $previousSha -Fast -AllowDowngrade; if one does not (drift), the tool refuses it until that is settled at the host.")
        }
    }
    $live = [int][math]::Floor(((Get-Date) - $swapAt).TotalSeconds)
    Write-Host "DEPLOY-TIMING live_s=$live (the first check to both services deployed, watched and answering)" -ForegroundColor Cyan
    Write-RiskLedger @{ event = "confirmed"; tag = $Tag; path = "fast"; target = "stack-deploy"; previous = $previousSha
        to_swap_s = $toSwap; live_s = $live } | Out-Null
    Write-Host "HELD on the stack host: $($release.Detail)." -ForegroundColor Green
    Write-DeployResult -Outcome "held"
    Complete-ConfirmedDeploy -Sha $Tag -PreviousSha $previousSha
    Write-Host "Deployed $Tag by digest on the stack host: $($stackTarget.PlatformUrl). The briefing runs there, not from here." -ForegroundColor Green
    if ($byHand) { Write-Host "THE WAY BACK to $previousSha, also while MyKronos is down: Deploy-ByHand.ps1 -Action Back -Reason ""<why>""" -ForegroundColor Cyan }
    if ($riskSummary) { Write-Host $riskSummary -ForegroundColor DarkGray }
    return
}

if ($Fast) {
    # [TheHub #62424] By digest: content-addressed, so what is pulled is what
    # CI pushed and the verdict named, whatever the tag points at now. Both
    # are pulled and their stamps checked before anything is re-tagged, so a
    # failure leaves even the local pointers where they were.
    $fastImages = [ordered]@{ "mykronos-backend" = $fastVerdict.Backend; "mykronos-frontend" = $fastVerdict.Frontend }
    Write-Host "Pulling the images the verdict names from $Registry by digest..." -ForegroundColor Cyan
    foreach ($name in $fastImages.Keys) {
        docker pull "$Registry/$name@$($fastImages[$name])"
        if ($LASTEXITCODE -ne 0) {
            Stop-BeforeMove -Kind "pull_failed" -Message ("Could not pull $Registry/$name@$($fastImages[$name]). " +
                "The verdict names the digest the pipeline pushed to the LAN registry; is it $Registry (the Registry setting, or -Registry)?")
        }
    }
    foreach ($name in $fastImages.Keys) {
        $stamp = $null
        $envLines = docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$Registry/$name@$($fastImages[$name])" 2>$null
        foreach ($line in @($envLines)) { if ("$line" -match '^MYKRONOS_BUILD_SHA=(.*)$') { $stamp = $Matches[1].Trim() } }
        if ($stamp -cne $Tag) {
            Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "digest"; kind = "image_mismatch"; path = "fast";
                image = "$name@$($fastImages[$name])"; stamp = $stamp; deployed = $previousSha } | Out-Null
            Stop-BeforeMove -Kind "image_mismatch" -Message ("$name@$($fastImages[$name]) carries MYKRONOS_BUILD_SHA " +
                "'$stamp', not $Tag. Nothing running was changed.")
        }
    }
    # [TheHub #63054, N1] The local image id each digest pulled: after the swap
    # each container's .Image must be exactly it. A container's .Image is that
    # id (the config digest), never the manifest digest the verdict names.
    $fastImageIds = @{}
    foreach ($name in $fastImages.Keys) {
        $fastImageIds[$name] = Get-PulledImageId -Ref "$Registry/$name@$($fastImages[$name])"
        if (-not $fastImageIds[$name]) {
            Write-RiskLedger @{ event = "refused"; tag = $Tag; state = "digest"; kind = "image_mismatch"; path = "fast";
                image = "$name@$($fastImages[$name])"; reason = "image id unreadable"; deployed = $previousSha } | Out-Null
            Stop-BeforeMove -Kind "image_mismatch" -Message ("The image id of $Registry/$name@$($fastImages[$name]) could not be read, " +
                "so the swap could not be checked against it. Nothing running was changed.")
        }
    }
    foreach ($name in $fastImages.Keys) {
        $ref = "$Registry/$name@$($fastImages[$name])"
        # The way back, by id, so nothing prunes it while the watch runs.
        $previousImage = $(if ($name -eq "mykronos-backend") { $switchBack.Backend } else { $switchBack.Frontend })
        docker tag $previousImage "$name`:switch-back"
        # compose runs `:latest`; the watcher's rollback supply looks for the sha's tag.
        docker tag $ref "$name`:latest"
        docker tag $ref "$Registry/$name`:$Tag"
    }
} elseif ($Restore -and $target.Resume) {
    # [TheHub #63047] A resume starts what is already on this host.
    Write-Host "No pull: a resume starts or recreates only containers on $(Format-Short $target.Sha), from images already here." -ForegroundColor DarkGray
} else {

# [TheHub #62970] By the digests the publish jobs recorded (Get-PublishRecord,
# above), never by tag: content-addressed, so a tag moved after publish
# changes nothing that is pulled.
$publishedImages = [ordered]@{ "mykronos-backend" = $published.Backend; "mykronos-frontend" = $published.Frontend }
Write-Host "Pulling images from $Registry by the digests $($published.Build) recorded for $(Format-Short $Tag)..." -ForegroundColor Cyan
# [TheHub #61644] Both are pulled before either is retagged, so a failed pull
# leaves even the local `:latest` pointers where they were: a pre-move refusal.
foreach ($name in $publishedImages.Keys) {
    docker pull "$Registry/$name@$($publishedImages[$name])"
    if ($LASTEXITCODE -ne 0) {
        Stop-BeforeMove -Kind "pull_failed" -Message ((@(
                    "Could not pull $Registry/$name@$($publishedImages[$name]).",
                    "",
                    "  * The publish record names the digest the pipeline pushed to the LAN",
                    "    registry. Is $Registry the registry it pushed to (the Registry setting, or -Registry)?",
                    "  * Is the registry up? docker ps --filter name=mykronos-registry"
                )) -join [Environment]::NewLine)
    }
}
foreach ($name in $publishedImages.Keys) {
    $ref = "$Registry/$name@$($publishedImages[$name])"
    # Retagged to `:latest` locally because compose defaults to
    # `mykronos-backend:latest` and takes no tag of its own. The local tag is
    # the deploy's own pointer, not the registry's -- which is the whole reason
    # this works without touching the compose file or the env file.
    docker tag $ref "$name`:latest"
    # The watcher's rollback supply (AutoDeploy.ps1) looks for the sha's tag here.
    docker tag $ref "$Registry/$name`:$Tag"
}

}  # end of: the pull by the publish record, without -Fast

# The App private key stays on the host and is bind-mounted read-only. Spec 12
# section 2 keeps it out of repositories and out of image layers, and an image
# layer is something people pull.
$keyPath = Read-EnvValue $backendEnv "MYKRONOS_GITHUB_APP_PRIVATE_KEY_PATH"
if ($keyPath -and (Test-Path $keyPath)) {
    $env:MYKRONOS_GITHUB_APP_KEY_HOST_PATH = (Resolve-Path $keyPath).Path
    Write-Host "GitHub App key will be mounted read-only." -ForegroundColor DarkGray
} else {
    Write-Host "No GitHub App key found; compose refuses to start without it. Set MYKRONOS_GITHUB_APP_PRIVATE_KEY_PATH in backend/.env." -ForegroundColor Yellow
}

if ($MigrateFrom) {
    if (-not (Test-Path $MigrateFrom)) { throw "No such directory: $MigrateFrom" }
    Write-Host "`nMigrating existing data into the volume..." -ForegroundColor Cyan
    docker volume create mykronos_mykronos-data | Out-Null
    # Through a helper container: the volume is not reachable from the host
    # filesystem on Docker Desktop.
    # Three things this has to get right, each of which failed on the first
    # attempt and each of which failed *quietly*:
    #
    # 1. The SQLite write-ahead log. Copying mykronos.db alone leaves every
    #    write since the last checkpoint behind - 1.8MB of it, including every
    #    onboarded repository. The database opens cleanly and reports nothing.
    # 2. The lake's _manifest.duckdb persists views naming the host's paths.
    #    Carried across, the catalog reads 93 Parquet files as zero rows.
    #    Deleting it makes the catalog rebuild the views where the data now is.
    # 3. Ownership. `cp -a` preserves the host's, the container runs as uid
    #    10001, and SQLite then fails with "attempt to write a readonly
    #    database" - which surfaces as an unhealthy container.
    #
    # All three produce a platform that starts, answers, and is empty. That is
    # the worst possible outcome for a migration, so each is handled here and
    # the row counts are checked afterwards rather than assumed.
    $src = (Resolve-Path $MigrateFrom).Path
    # One line, not a here-string: PowerShell here-strings emit CRLF, and
    # `sh -c` reads the carriage returns as part of each command. The first
    # attempt failed with nothing useful in the output.
    $script = "set -e; " +
        "cp -a /from/datalake /data/; " +
        "cp -a /from/mykronos.db /data/; " +
        "cp -a /from/mykronos.db-wal /data/ 2>/dev/null || true; " +
        "cp -a /from/mykronos.db-shm /data/ 2>/dev/null || true; " +
        "rm -f /data/datalake/_manifest.duckdb; " +
        "chown -R 10001:10001 /data; ls -la /data"
    docker run --rm -v "${src}:/from:ro" -v "mykronos_mykronos-data:/data" alpine:3.19 sh -c $script
    if ($LASTEXITCODE -ne 0) { throw "Migration failed; not starting." }
}

function Write-RiskSummaryLine {
    <#
        The last thing on the screen, every run. The banner above is separated
        from here by a pull, a three-minute health wait and a full briefing -
        long enough for "could not ask" to have scrolled out of sight before
        the operator looks up. So the verdict is stated again at the end,
        where the eye lands.
    #>
    if (-not $riskSummary) { return }
    $color = if ($riskSummary.StartsWith("Risk gate: allow")) {
        "DarkGray"
    } elseif ($riskSummary.StartsWith("Risk gate: OVERRIDDEN") -or $riskSummary.StartsWith("Risk gate: not asked - RESTORE")) {
        "Red"
    } else {
        "Yellow"
    }
    Write-Host $riskSummary -ForegroundColor $color
}

if ($NoStart) {
    Write-RiskSummaryLine
    Write-DeployResult -Outcome "staged"
    return
}

# Slack (B-035, D-112 as amended, D-137). The notifier posts as this host's one
# Slack bot - the identity the Concourse pipelines already post as - to the
# channel their alerts go to. Both are read from Vault at team scope with the
# read-only Concourse token, the same two paths the pipelines resolve
# `((slack-bot-token))` and `((slack-alert-channel))` from, and are handed to
# compose through this process's environment, which compose prefers over
# --env-file. So the token is never pasted into backend/.env and never
# printed: only which names resolved is said.
#
# Fails open, like the risk gate. A sealed Vault leaves whatever backend/.env
# says (normally empty), and the backend's own startup warning then reports a
# notifier addressed to nobody - a deploy is not blocked by a chat service.
$slackFromVault = [ordered]@{
    "MYKRONOS_SLACK_BOT_TOKEN" = "concourse/main/slack-bot-token"
    "MYKRONOS_SLACK_CHANNEL"   = "concourse/main/slack-alert-channel"
}
$concourseEnv = Join-Path $here "..\concourse\.env"
$vaultToken = if (Test-Path $concourseEnv) { Read-EnvValue $concourseEnv "CONCOURSE_VAULT_TOKEN" } else { $null }
$slackResolved = @()
if ($vaultToken) {
    # `-e VAULT_TOKEN` with no value forwards it from this process's
    # environment, so the token is never in docker's command line.
    $prior = $env:VAULT_TOKEN
    $env:VAULT_TOKEN = $vaultToken
    foreach ($name in $slackFromVault.Keys) {
        try {
            $value = docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN `
                mykronos-vault vault read -field=value $slackFromVault[$name] 2>$null
            if ($LASTEXITCODE -eq 0 -and $value) {
                Set-Item -Path "env:$name" -Value (($value -join "").Trim())
                $slackResolved += $name
            }
        } catch {
            # Unresolved names are reported as missing just below; Slack is
            # optional for a deploy. The exception text is not echoed: this
            # block runs with a Vault token in the environment.
            Write-Verbose "Slack: could not read $name from Vault."
        }
        $value = $null
    }
    $env:VAULT_TOKEN = $prior
}
if ($slackResolved.Count -eq $slackFromVault.Count) {
    Write-Host "Slack bot token and channel resolve from Vault (concourse/main)." -ForegroundColor DarkGray
} else {
    $missing = @($slackFromVault.Keys | Where-Object { $slackResolved -notcontains $_ }) -join ", "
    Write-Host "Slack: $missing not readable from Vault; backend/.env decides, and is normally empty." -ForegroundColor Yellow
    Write-Host "  Is Vault sealed? ..\concourse\vault-unseal.ps1" -ForegroundColor DarkGray
}

# [TheHub #63047] THE RESUME. Its own block, ending in `return`, like the fast
# swap below. Under the lock, with the Slack names and the GitHub App key in
# this process's environment, so a container compose recreates gets them.
if ($Restore -and $target.Resume) {
Push-Location $here
try {
    Write-Host "`nRESTORE RESUME (kind=restore_resume) of $(Format-Short $target.Sha)..." -ForegroundColor Cyan
    $resumed = Invoke-RestoreResume -Previous $target.Sha -EnvFile $backendEnv -ComposeDir $here
    Write-RiskLedger @{ event = "resumed"; kind = "restore_resume"; tag = $Tag; restores = $target.Sha;
        failed_deploy = $target.Deploy; start = @($resumed.Start); recreate = @($resumed.Recreate);
        ok = $resumed.Ok; result = $resumed.Detail } | Out-Null
    Write-RiskSummaryLine
    if (-not $resumed.Ok) {
        throw "RESTORE RESUME FAILED (kind=restore_resume): $($resumed.Detail)"
    }
    Write-Host "RESTORE RESUMED (kind=restore_resume): $($resumed.Detail)" -ForegroundColor Green
} finally {
    foreach ($name in $slackResolved) { Remove-Item -Path "env:$name" -ErrorAction SilentlyContinue }
    Pop-Location
}
return
}  # end of: the resume

# [TheHub #62424] THE FAST SWAP. Its own block, ending in `return`, so the path
# without -Fast below reads exactly as it did. Everything from compose up on
# either holds for the 15-minute watch or switches back to the images that ran
# before (their ids, read before the pull) and exits non-zero. The Slack names
# stay in this process's environment until the end, so a switch-back's compose
# up hands the restored backend the same notifier.
if ($Fast) {
Push-Location $here
try {
    $script:fastSettled = $false
    function Invoke-FastSwitchBack {
        param([string]$Reason, [string]$Detail)
        $script:fastSettled = $true
        Write-Host "BREACH ($Reason): $Detail" -ForegroundColor Red
        Write-Host "Switching back to $(Format-Short $previousSha), the images that ran before..." -ForegroundColor Yellow
        $back = Invoke-DeploySwitchBack -BackendImage $switchBack.Backend -FrontendImage $switchBack.Frontend `
            -PreviousSha $previousSha -PreviousFrontendSha $previousFrontendSha -EnvFile $backendEnv -ComposeDir $here
        Write-RiskLedger @{ event = "switch_back"; tag = $Tag; path = "fast"; reason = $Reason; detail = $Detail;
            restored = $previousSha; ok = $back.Ok; result = $back.Detail } | Out-Null
        Write-RiskSummaryLine
        if ($back.Ok) {
            Write-DeployResult -Outcome "switched_back" -Kind $Reason -SwitchBackOk $true
            throw ("SWITCHED BACK to $(Format-Short $previousSha) after $Reason ($Detail). $Tag is not running; " +
                "$($back.Detail). The deploy-risk-log.jsonl line says why.")
        }
        # [TheHub #63047, D3] What -Restore does next depends on where the
        # backend is: still on $Tag, it restores $previousSha in full; already
        # back on $previousSha, it resumes (kind=restore_resume), starting
        # only what is not running on that sha; anything else it refuses.
        Write-DeployResult -Outcome "switch_back_failed" -Kind $Reason -SwitchBackOk $false
        throw ("SWITCH-BACK FAILED after $Reason ($Detail): $($back.Detail). " +
            "Run .\deploy.ps1 -Tag $previousSha -Registry $Registry -Restore (the watcher runs it): it restores " +
            "$(Format-Short $previousSha) if the backend still runs $(Format-Short $Tag), resumes it (kind=restore_resume: " +
            "starts only the containers left unstarted on $(Format-Short $previousSha), pulls nothing) if the backend is " +
            "already back on it, and refuses any other mix (restore_refused), which needs a person.")
    }

    $swapAt = Get-Date
    $toSwap = [int][math]::Floor(($swapAt - $calledAt).TotalSeconds)
    Write-Host "DEPLOY-TIMING to_swap_s=$toSwap (from the call to compose up; nothing waited for the gate)" -ForegroundColor Cyan
    # Anything that goes wrong from compose up to the end of the watch, a
    # throw included, switches back: an error is not a watch that held.
    try {
        docker compose --env-file $backendEnv up -d
        if ($LASTEXITCODE -ne 0) { Invoke-FastSwitchBack -Reason "compose" -Detail "docker compose up exited $LASTEXITCODE" }

        Write-Host "`nWaiting for both containers to report healthy..." -ForegroundColor Cyan
        $health = Wait-DeployHealthy
        Write-Host "  $($health.Detail)"
        if (-not $health.Ok) { Invoke-FastSwitchBack -Reason "health" -Detail $health.Detail }
        $fastRunning = Get-RunningBuildSha
        if ($fastRunning -cne $Tag) {
            Invoke-FastSwitchBack -Reason "stamp" -Detail "the backend reports '$fastRunning', not $Tag"
        }
        # Both containers: a frontend left on the old image is a half swap.
        $frontendStamp = Get-ContainerStamp -Name "mykronos-frontend"
        if ($frontendStamp -cne $Tag) {
            Invoke-FastSwitchBack -Reason "stamp" -Detail "the frontend reports '$frontendStamp', not $Tag"
        }
        # [TheHub #63054, N1] The stamps say which commit; the image ids say
        # it is exactly the image the verdict's digest pulled, not another
        # build of that commit (a hand build, a re-tag) that compose ran.
        $bound = Test-SwapImage -Want $fastImageIds
        if (-not $bound.Ok) { Invoke-FastSwitchBack -Reason "digest" -Detail $bound.Detail }
        Write-Host "  $($bound.Detail)" -ForegroundColor DarkGray
        $smoke = Test-DeploySmoke
        if (-not $smoke.Ok) { Invoke-FastSwitchBack -Reason "smoke" -Detail $smoke.Detail }
        $liveAt = Get-Date
        $live = [int][math]::Floor(($liveAt - $swapAt).TotalSeconds)
        Write-Host "DEPLOY-TIMING live_s=$live (compose up to healthy, stamped and smoked)" -ForegroundColor Cyan
        Write-Host "Confirmed by stamp and smoke: the backend is running $Tag ($($smoke.Detail))." -ForegroundColor Green

        $watch = Invoke-DeployWatch -Sha $Tag -Since $liveAt
        if ($watch.Verdict -eq "superseded") {
            $script:fastSettled = $true
            Write-RiskLedger @{ event = "superseded"; tag = $Tag; path = "fast"; detail = $watch.Detail } | Out-Null
            Write-DeployResult -Outcome "superseded"
            throw "WATCH SUPERSEDED: $($watch.Detail). Another deploy replaced $Tag during its watch; nothing was switched back or recorded."
        }
        if ($watch.Verdict -ne "held") { Invoke-FastSwitchBack -Reason $watch.Reason -Detail $watch.Detail }
    } catch {
        if ($script:fastSettled) { throw }
        Invoke-FastSwitchBack -Reason "error" -Detail $_.Exception.Message
    }

    Write-RiskLedger @{ event = "confirmed"; tag = $Tag; path = "fast"; previous = $previousSha;
        samples = $watch.Samples; to_swap_s = $toSwap; live_s = $live } | Out-Null
    Write-Host "WATCH HELD: $Tag ran for the watch with no breach ($($watch.Detail))." -ForegroundColor Green
    # The deploy's intent is met here; a step after it that fails (the
    # recorder) exits non-zero after `held`, which the watcher reads as
    # success_with_warning.
    Write-DeployResult -Outcome "held"
    Complete-ConfirmedDeploy -Sha $Tag -PreviousSha $previousSha
    Write-Host "Deployed $Tag by digest. http://127.0.0.1:3100 and http://127.0.0.1:8100" -ForegroundColor Green

    # The briefing, as below, and never fatal.
    Write-Host ""
    docker exec mykronos-backend mykronos briefing
    if ($LASTEXITCODE -ne 0) {
        Write-Host "The briefing did not run. The deploy itself is fine; run 'docker exec mykronos-backend mykronos briefing' to see why." -ForegroundColor Yellow
    }
    Write-Host ""
    Write-RiskSummaryLine
} finally {
    foreach ($name in $slackResolved) { Remove-Item -Path "env:$name" -ErrorAction SilentlyContinue }
    Pop-Location
}
return
}  # end of: the fast swap

Push-Location $here
try {
    docker compose --env-file $backendEnv up -d
    if ($LASTEXITCODE -ne 0) { throw "docker compose up failed" }
    # Out of this session's environment as soon as compose has read them, so
    # a deploy run from an interactive shell does not leave the token behind.
    foreach ($name in $slackResolved) { Remove-Item -Path "env:$name" -ErrorAction SilentlyContinue }

    Write-Host "`nWaiting for health..." -ForegroundColor Cyan
    $deadline = (Get-Date).AddMinutes(3)
    do {
        Start-Sleep -Seconds 10
        $backend = (docker inspect -f '{{.State.Health.Status}}' mykronos-backend 2>$null)
        $frontend = (docker inspect -f '{{.State.Health.Status}}' mykronos-frontend 2>$null)
        Write-Host "  backend=$backend frontend=$frontend"
    } while (((Get-Date) -lt $deadline) -and (($backend -ne "healthy") -or ($frontend -ne "healthy")))

    if ($backend -ne "healthy") { throw "Backend did not become healthy: docker compose logs backend" }
    # The frontend is checked as well, not only waited for. On 2026-10-22
    # compose left mykronos-frontend in `created`, never started; the loop
    # above ran out its three minutes, this script said "Deployed", and the
    # dashboard answered 502 until someone noticed. A container that was
    # created and not started is started once here; anything else stops.
    if ($frontend -ne "healthy") {
        $state = (docker inspect -f '{{.State.Status}}' mykronos-frontend 2>$null)
        if ($state -eq "created") {
            Write-Host "  frontend was created but never started; starting it" -ForegroundColor Yellow
            docker start mykronos-frontend | Out-Null
            $deadline = (Get-Date).AddMinutes(2)
            do {
                Start-Sleep -Seconds 5
                $frontend = (docker inspect -f '{{.State.Health.Status}}' mykronos-frontend 2>$null)
            } while (((Get-Date) -lt $deadline) -and ($frontend -ne "healthy"))
        }
        if ($frontend -ne "healthy") {
            throw "Frontend did not become healthy (state: $state, health: $frontend): docker compose logs frontend"
        }
    }

    # Healthy is not the same fact as "running what you asked for". A stale
    # image answers /healthz perfectly well, which is how production came to be
    # eight days old behind entirely green indicators (#361). The image carries
    # its commit (#363), so the deploy can check its own work rather than
    # report success and leave the question open.
    #
    # Never fatal when it cannot be answered: an older image that predates
    # MYKRONOS_BUILD_SHA reports no sha, and refusing to finish a deploy over a
    # missing field would be worse than saying so.
    # [D-125] No longer conditional on the tag not being `latest`: every deploy
    # now names a sha, so "healthy" and "running what you asked for" can always
    # be told apart. That is the whole reason the sha is mandatory.
    # [D-157, TheHub #60722] Read from the container's own stamp, not from
    # /healthz. The public /healthz no longer carries the sha (it told the
    # internet which commit to diff), and the stamp needs no token. It is the
    # same MYKRONOS_BUILD_SHA the backend serves as `build.sha`: the image's
    # ENV, which compose does not override.
    $running = Get-RunningBuildSha
    # A restore may pull a short tag; what it must run is exactly the full
    # sha the ledger recorded, so a colliding prefix cannot pass as one.
    $restoreMismatch = $false
    $tookTag = $false
    if ($running) {
        if ($Restore) {
            $tookTag = ($running.ToLowerInvariant() -ceq $target.Sha)
            $restoreMismatch = -not $tookTag
        } else {
            $tookTag = ($running -eq $Tag -or $Tag.StartsWith($running) -or $running.StartsWith($Tag))
        }
    }
    if (-not $running) {
        Write-Host "The running image does not report a build sha; cannot confirm the tag took." -ForegroundColor Yellow
    } elseif ($tookTag) {
        Write-Host "Confirmed: the backend is running $Tag." -ForegroundColor Green
        # [TheHub #61046] Only a confirmed deploy is recorded: on a mismatch
        # the stories in the range are not what is running.
        Invoke-DeployRecorder -Sha $running -PreviousSha $previousSha
        if (-not $Restore) { Invoke-ReleaseNote -Sha $running -PreviousSha $previousSha -Answer $answer }
    } else {
        # Not a throw. The stack is up and healthy; what failed is the
        # deploy's intent, and the operator needs both facts.
        Write-Host "MISMATCH: asked for $Tag, the container reports $running." -ForegroundColor Red
        Write-Host "          The stack is healthy but it is not the artifact you asked for." -ForegroundColor Red
    }

    Write-Host "`nDeployed. http://localhost:3100 and http://localhost:8100" -ForegroundColor Green

    # The briefing, every time, because "it deployed" is not the same fact as
    # "the backlog is moving". Its first section reports lanes whose scans are
    # failing — and a finding closes only after two consecutive *successful*
    # scans see it gone, so a broken lane freezes its findings open however
    # well the code was fixed. On 2026-09-01 that was 115 DAST findings
    # against security headers that had already shipped and were being served
    # on the wire, and nothing anywhere said so.
    #
    # Never fatal. A deploy that worked did work, and a briefing that cannot
    # read the lake must not retract that.
    Write-Host ""
    docker exec mykronos-backend mykronos briefing
    if ($LASTEXITCODE -ne 0) {
        Write-Host "The briefing did not run. The deploy itself is fine; run 'docker exec mykronos-backend mykronos briefing' to see why." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-RiskSummaryLine
    if ($restoreMismatch) {
        throw "RESTORE MISMATCH: the restore was of $($target.Sha), and the backend reports $running."
    }
} finally {
    foreach ($name in $slackResolved) { Remove-Item -Path "env:$name" -ErrorAction SilentlyContinue }
    Pop-Location
}

} finally {
    # [TheHub #61610] Released only by the run that took it: a run under the
    # watcher's token leaves the lock for the watcher's rollback step.
    Exit-MykronosDeployLock $deployLock
}
